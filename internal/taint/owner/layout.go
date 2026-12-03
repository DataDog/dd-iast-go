// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"reflect"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner/internal/knobs"
)

type spanLayout struct {
	mu, integration, spanType uintptr
	valid                     bool
}

var tracerLayout = findSpanLayout(reflect.TypeOf(tracer.Span{}))
var missingReported atomic.Bool

func init() {
	if !tracerLayout.valid {
		instrumentation.Instance.TelemetryLog().Warn("iast: server wrapper check disabled: tracer span layout changed")
	}
}

func findSpanLayout(t reflect.Type) spanLayout {
	if t.Kind() != reflect.Struct {
		return spanLayout{}
	}
	mu, a := t.FieldByName("mu")
	integration, b := t.FieldByName("integration")
	spanType, c := t.FieldByName("spanType")
	if !a || !b || !c || mu.Type != reflect.TypeOf(sync.RWMutex{}) || integration.Type.Kind() != reflect.String || spanType.Type.Kind() != reflect.String {
		return spanLayout{}
	}
	return spanLayout{mu.Offset, integration.Offset, spanType.Offset, true}
}

func checkMissingWrapper(span *tracer.Span) {
	if !heapranges.Enabled() || !tracerLayout.valid {
		return
	}
	bits := installed.Load()
	if f := knobs.HiddenWrapper; f != nil {
		bits &^= f()
	}
	if bits&3 == 3 {
		return
	}
	p := unsafe.Pointer(span) //nolint:gosec // Offsets are checked against the tracer type.
	mu := (*sync.RWMutex)(unsafe.Add(p, tracerLayout.mu))
	mu.RLock()
	component := *(*string)(unsafe.Add(p, tracerLayout.integration))
	kind := *(*string)(unsafe.Add(p, tracerLayout.spanType))
	mu.RUnlock()
	var bit uint32
	var name string
	switch component {
	case "net/http":
		bit, name = 1, "BeforeHandle"
	case "go-chi/chi.v5":
		bit, name = 2, "StartRequestSpan"
	}
	if kind == "web" && bit != 0 && bits&bit == 0 && missingReported.CompareAndSwap(false, true) {
		telemetry.ServerWrapperMissing.Add(1)
		heapranges.Trip("missing server wrapper: " + name)
	}
}
