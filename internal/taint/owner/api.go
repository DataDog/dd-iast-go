// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"context"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func fromContext(ctx context.Context) heapranges.Owner {
	if ctx != nil {
		if h, ok := ctx.Value(contextKey{}).(requestHandle); ok {
			return h.owner
		}
	}
	return heapranges.GoroutineOwner()
}

// WithSpan calls fn while the current request owner is pinned.
func WithSpan(ctx context.Context, fn func(*tracer.Span)) {
	if !heapranges.Enabled() || fn == nil {
		return
	}
	t := globalTable.Load()
	if t == nil {
		return
	}
	t.withSpan(fromContext(ctx), fn)
}

func (t *table) withSpan(requestOwner heapranges.Owner, fn func(*tracer.Span)) {
	s := t.pin(requestOwner)
	if s == nil {
		return
	}
	defer t.unpin(requestOwner)
	if span := s.serverSpan.Load(); span != nil {
		fn(span)
	}
}

// AddSource labels memory for the current request.
func AddSource(ctx context.Context, p unsafe.Pointer, n uintptr, kind heapranges.Kind, origin constants.Origin, name, value string) bool {
	if !heapranges.Enabled() || p == nil || n < 2 || n > 64*1024 {
		return false
	}
	t := globalTable.Load()
	if t == nil {
		telemetry.TaintDropped[telemetry.OwnerNotFound].Add(1)
		return false
	}
	requestOwner := fromContext(ctx)
	if requestOwner == heapranges.NoOwner {
		telemetry.TaintDropped[telemetry.OwnerNotFound].Add(1)
		return false
	}
	return t.addSource(requestOwner, p, n, kind, origin, name, value)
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
