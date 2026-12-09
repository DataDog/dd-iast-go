// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"io"
	"reflect"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/ext"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner/internal/knobs"
)

type spanMetadata interface {
	Get(string) (string, bool)
}

type spanLayout struct {
	mu, integration, meta uintptr
	metaType              reflect.Type
	valid                 bool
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
	meta, c := t.FieldByName("meta")
	metadata := reflect.TypeOf((*spanMetadata)(nil)).Elem()
	if !a || !b || !c || len(mu.Index) != 1 || len(integration.Index) != 1 || len(meta.Index) != 1 || mu.Type != reflect.TypeOf(sync.RWMutex{}) || integration.Type.Kind() != reflect.String || !reflect.PointerTo(meta.Type).Implements(metadata) {
		return spanLayout{}
	}
	return spanLayout{mu.Offset, integration.Offset, meta.Offset, meta.Type, true}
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
	var kind, name string
	func() {
		mu.RLock()
		defer mu.RUnlock()
		component := *(*string)(unsafe.Add(p, tracerLayout.integration))
		var bit uint32
		switch component {
		case "net/http":
			bit, name = 1, "BeforeHandle"
		case "go-chi/chi.v5":
			bit, name = 2, "StartRequestSpan"
		}
		if bit == 0 || bits&bit != 0 {
			return
		}
		meta := reflect.NewAt(tracerLayout.metaType, unsafe.Add(p, tracerLayout.meta)).Interface().(spanMetadata)
		kind, _ = meta.Get(ext.SpanKind)
	}()
	if kind == ext.SpanKindServer && missingReported.CompareAndSwap(false, true) {
		telemetry.ServerWrapperMissing.Add(1)
		heapranges.Trip("missing server wrapper: " + name)
	}
}

// continueLayout is 0 before the first check, 1 plus the offset of the wrapped body when the layout is
// the expected one, or badContinueLayout.
var continueLayout atomic.Uintptr

const badContinueLayout = ^uintptr(0)

func findContinueLayout(t reflect.Type) (uintptr, bool) {
	if t.Kind() != reflect.Struct {
		return 0, false
	}
	field, ok := t.FieldByName("readCloser")
	if !ok || len(field.Index) != 1 || field.Type != reflect.TypeFor[io.ReadCloser]() {
		return 0, false
	}
	return field.Offset, true
}

// hookedBody returns the body object when its Read has a body hook.
func hookedBody(body io.ReadCloser) (unsafe.Pointer, reflect.Type) {
	if body == nil {
		return nil, nil
	}
	t := reflect.TypeOf(body)
	if t.Kind() != reflect.Pointer {
		return nil, nil
	}
	elem := t.Elem()
	switch elem.PkgPath() {
	case "net/http":
		if name := elem.Name(); name != "body" && name != "http2requestBody" && name != "expectContinueReader" {
			return nil, nil
		}
	case "net/http/internal/http2":
		if elem.Name() != "requestBody" {
			return nil, nil
		}
	default:
		return nil, nil
	}
	return reflect.ValueOf(body).UnsafePointer(), elem
}

// bodyReceiver returns the object that the body Read hook sees as its receiver for this request body, or nil.
// It returns only heap objects of the hooked types: a weak pointer cannot refer to other memory.
func bodyReceiver(body io.ReadCloser) unsafe.Pointer {
	p, elem := hookedBody(body)
	if p == nil || elem.Name() != "expectContinueReader" {
		return p
	}
	layout := continueLayout.Load()
	if layout == 0 {
		layout = badContinueLayout
		broken := knobs.BrokenBodyLayout != nil && knobs.BrokenBodyLayout()
		if offset, ok := findContinueLayout(elem); ok && !broken {
			layout = offset + 1
		}
		if continueLayout.CompareAndSwap(0, layout) && layout == badContinueLayout {
			instrumentation.Instance.TelemetryLog().Warn("iast: request body taint disabled for Expect: 100-continue requests: net/http layout changed")
		}
	}
	if layout == badContinueLayout {
		return nil
	}
	inner, innerType := hookedBody(*(*io.ReadCloser)(unsafe.Add(p, layout-1)))
	if inner == nil || innerType.Name() == "expectContinueReader" {
		return nil
	}
	return inner
}
