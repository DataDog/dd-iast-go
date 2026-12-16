// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"context"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// noescape hides a pointer from escape analysis, for callees that only read or copy the memory during the call.
//
//go:linkname noescape runtime.noescape
//go:noescape
func noescape(unsafe.Pointer) unsafe.Pointer

func fromContext(ctx context.Context) heapranges.Owner {
	if ctx != nil {
		if h, ok := ctx.Value(contextKey{}).(requestHandle); ok {
			return h.owner
		}
	}
	return heapranges.GoroutineOwner()
}

// WithSpan calls fn while the current request owner is pinned. When a request
// owner exists but cannot be used, WithSpan does not call fn, and returns the
// counter of dropped taint for the reason. The caller adds to it only when the
// call had taint: a clean call drops nothing.
func WithSpan(ctx context.Context, fn func(*tracer.Span)) *atomic.Uint64 {
	if !heapranges.Enabled() || fn == nil {
		return nil
	}
	t := globalTable.Load()
	if t == nil {
		return nil
	}
	return t.withSpan(fromContext(ctx), fn)
}

func (t *table) withSpan(requestOwner heapranges.Owner, fn func(*tracer.Span)) *atomic.Uint64 {
	s, dropped := t.tryPin(requestOwner)
	if s == nil {
		return dropped
	}
	defer t.unpin(requestOwner)
	if span := s.serverSpan.Load(); span != nil {
		fn(span)
	}
	return nil
}

// AddSource labels memory for the current request.
func AddSource(ctx context.Context, p unsafe.Pointer, n uintptr, kind heapranges.Kind, origin constants.Origin, name, value string) bool {
	if !heapranges.Enabled() {
		return false
	}
	t := globalTable.Load()
	if t == nil {
		if labelSize(p, n) {
			telemetry.TaintDropped[telemetry.OwnerNotFound].Add(1)
		}
		return false
	}
	return t.addManualSource(fromContext(ctx), p, n, kind, origin, name, value)
}

// addManualSource counts the call in the executed source metric for a live owner, before the checks on the
// value: the count must not depend on the value. A value that cannot have a label adds to no drop counter.
func (t *table) addManualSource(owner heapranges.Owner, p unsafe.Pointer, n uintptr, kind heapranges.Kind, origin constants.Origin, name, value string) bool {
	valid := labelSize(p, n)
	s, dropped := t.tryPin(owner)
	if s == nil {
		if owner == heapranges.NoOwner {
			dropped = &telemetry.TaintDropped[telemetry.OwnerNotFound]
		}
		if valid && dropped != nil {
			dropped.Add(1)
		}
		return false
	}
	defer t.unpin(owner)
	telemetry.ExecutedSource.Add(origin)
	if !valid {
		return false
	}
	return t.addSource(owner, p, n, kind, origin, name, value)
}

// labelSize reports whether the n bytes at p can get a source label.
func labelSize(p unsafe.Pointer, n uintptr) bool {
	return p != nil && n >= 2 && n <= maxSourceValue
}

// LabelBody labels the n bytes that a request body Read wrote at p, for the request that registered receiver.
func LabelBody(receiver, p unsafe.Pointer, n uintptr) {
	// The label keeps the kind that the destination has: a buffer that only instrumented code writes needs no
	// copy of its bytes. A decoder that reads the body into an array that it just allocated says so before the read.
	kind := heapranges.Recorded
	if heapranges.TakePrivateRead(receiver) {
		kind = heapranges.Private
	}
	if receiver == nil || p == nil || n == 0 || !heapranges.Enabled() {
		return
	}
	t := globalTable.Load()
	if t == nil || t.busy.Load() == 0 {
		return
	}
	defer heapranges.Recover("request source: body")
	t.labelBodyKind(receiver, noescape(p), n, kind)
}

// Relabel gives a more specific origin and a name to memory that has a coarse origin of the current request.
// It never labels other memory.
func Relabel(ctx context.Context, p unsafe.Pointer, n uintptr, to constants.Origin, name string) {
	if !heapranges.Enabled() {
		return
	}
	t := globalTable.Load()
	if t == nil {
		return
	}
	defer heapranges.Recover("request source: accessor")
	t.relabel(fromContext(ctx), noescape(p), n, to, name)
}

// RelabelWrapper is Relabel for the hook of a function that calls a second hooked accessor, which finds its
// owner from the goroutine. That accessor already counted the call in the executed source metric when the
// goroutine has a live request owner: the call is then not counted again.
func RelabelWrapper(ctx context.Context, p unsafe.Pointer, n uintptr, to constants.Origin, name string) {
	if !heapranges.Enabled() {
		return
	}
	t := globalTable.Load()
	if t == nil {
		return
	}
	defer heapranges.Recover("request source: accessor")
	t.relabelAfter(fromContext(ctx), heapranges.GoroutineOwner(), noescape(p), n, to, name)
}

// Attribute returns source information for the current request.
func Attribute(ctx context.Context, p unsafe.Pointer, n uintptr, buf []Segment) []Segment {
	if !heapranges.Enabled() || p == nil || n == 0 {
		return buf[:0]
	}
	t := globalTable.Load()
	if t == nil {
		return buf[:0]
	}
	return t.attribute(fromContext(ctx), p, n, buf)
}

// AttributeCached reuses copied sources within one finding.
func AttributeCached(ctx context.Context, p unsafe.Pointer, n uintptr, buf []Segment, cache map[heapranges.Origin]model.Source) []Segment {
	if !heapranges.Enabled() || p == nil || n == 0 {
		return buf[:0]
	}
	t := globalTable.Load()
	if t == nil {
		return buf[:0]
	}
	return t.attributeCached(fromContext(ctx), p, n, buf, cache)
}

// IsTainted reports whether the current request owns a labeled range.
func IsTainted(ctx context.Context, p unsafe.Pointer, n uintptr) bool {
	if !heapranges.Enabled() || p == nil || n == 0 {
		return false
	}
	t := globalTable.Load()
	if t == nil {
		return false
	}
	return t.isTainted(fromContext(ctx), p, n)
}
