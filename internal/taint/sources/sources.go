// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package sources holds the targets of the hooks that taint net/http request data.
package sources

import (
	"runtime"
	"strings"
	"sync/atomic"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// The woven standard library can run before this package's coverage metadata is ready.
var hooksReady atomic.Bool

// The declarations that the tools add to net/http, net/http/internal/http2 and net/url set these.
var httpWoven, http2Woven, urlWoven bool

func init() {
	if httpWoven {
		telemetry.InstrumentedSource[constants.OriginHttpRequestBody].Add(1)
		telemetry.InstrumentedSource[constants.OriginHttpRequestParameter].Add(2)
		telemetry.InstrumentedSource[constants.OriginHttpRequestCookieValue].Add(3)
		telemetry.InstrumentedSource[constants.OriginHttpRequestPathParameter].Add(1)
	}
	// The HTTP/2 body receiver is in net/http until go1.26, then in its own package.
	if version := runtime.Version(); http2Woven || (httpWoven && (version == "go1.26" || strings.HasPrefix(version, "go1.26."))) {
		telemetry.InstrumentedSource[constants.OriginHttpRequestBody].Add(1)
	}
	if urlWoven {
		telemetry.InstrumentedSource[constants.OriginHttpRequestParameter].Add(1)
	}
	if heapranges.Enabled() {
		hooksReady.Store(true)
	}
}

// CountPathParameterHooks adds n to the count of instrumented path parameter sources. The hooks of a framework
// call it from their init: this package cannot read a flag that a package it does not import sets later.
func CountPathParameterHooks(n uint64) {
	telemetry.InstrumentedSource[constants.OriginHttpRequestPathParameter].Add(n)
}

// EnterSource reports whether the hook with the given bypass token wraps the current call. It returns false in
// the call that the wrapper itself makes to the original function.
func EnterSource(token uint8) bool {
	return !heapranges.TakeGoroutineToken(token) && heapranges.Enabled()
}

// SetToken makes the next call of the hook with the given bypass token run the original function.
func SetToken(token uint8) {
	heapranges.SetGoroutineToken(token)
}
