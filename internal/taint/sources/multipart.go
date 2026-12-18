// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sources

import (
	"mime/multipart"
	"runtime"
	"strings"
	"sync/atomic"

	"github.com/DataDog/dd-iast-go/internal/instrumentation"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/sources/internal/knobs"
)

// maxFormValues is the number of values of 1 form that get the multipart origin. The other values keep the
// origin of the body: the work of the hook for 1 form has a bound.
const maxFormValues = 64

// multipartMinors lists the Go minors that have a drift golden for the function that the hook wraps.
var multipartMinors = [...]string{"go1.26", "go1.27"}

// multipartReady is the flag that the hook of mime/multipart reads.
var multipartReady atomic.Bool

// The declarations that the tools add to mime/multipart set this.
var multipartWoven bool

// goVersion is a variable for tests.
var goVersion = runtime.Version

func init() {
	if multipartWoven {
		telemetry.InstrumentedSource[constants.OriginHttpRequestMultipartParameter].Add(1)
	}
	startMultipart()
	knobs.MultipartReady = multipartReady.Load
	knobs.RestartMultipart = func(version string) {
		goVersion = runtime.Version
		if version != "" {
			goVersion = func() string { return version }
		}
		startMultipart()
	}
}

// startMultipart turns the hook of mime/multipart on when the Go version is a supported one.
func startMultipart() {
	multipartReady.Store(false)
	if !multipartWoven || !heapranges.Enabled() {
		return
	}
	version := goVersion()
	for _, minor := range multipartMinors {
		rest, found := strings.CutPrefix(version, minor)
		if found && (rest == "" || rest[0] < '0' || rest[0] > '9') {
			multipartReady.Store(true)
			return
		}
	}
	telemetry.HeapTaintProbeFailures.Add(1)
	instrumentation.Instance.Logger().Warn("mime/multipart form sources disabled: unsupported Go version %s", version)
}

// EnterMultipartForm reports whether the hook with the given bypass token wraps the current call of
// (*multipart.Reader).readForm. It returns false in the call that the wrapper itself makes to the original
// function. The first body read of a process can be inside the call: taint tracking then becomes active
// before the call returns.
func EnterMultipartForm(token uint8) bool {
	if heapranges.TakeGoroutineToken(token) {
		return false
	}
	if !heapranges.Enabled() && (!heapranges.Armed() || heapranges.GoroutineOwner() == heapranges.NoOwner) {
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

// MultipartForm gives the multipart parameter origin, with the name of the field, to the values of a form
// that the original function returned. The application does not have the form yet: no other goroutine writes
// its map. File names, part headers and file contents keep the origin of the body.
func MultipartForm(form *multipart.Form) {
	if form == nil {
		return
	}
	visited := 0
	for name, values := range form.Value {
		for _, value := range values {
			if visited == maxFormValues {
				return
			}
			visited++
			relabel(nil, value, constants.OriginHttpRequestMultipartParameter, name) //nolint:staticcheck // mime/multipart has no context: the owner comes from the goroutine.
		}
	}
}
