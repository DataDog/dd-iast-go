// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"context"
	"net/http"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
	"github.com/DataDog/dd-trace-go/v2/instrumentation/httptrace"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/spans"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

type contextKey struct{}
type requestHandle struct {
	owner heapranges.Owner
	uri   *byte
}

var installed atomic.Uint32

func init() { spans.RegisterFinishObserver(finished) }

// EnterServerWrapper reports whether the wrapper should run.
func EnterServerWrapper(token uint8) bool {
	if heapranges.TakeGoroutineToken(token) {
		return false
	}
	bit := uint32(1) << (token - 9)
	if installed.Load()&bit == 0 {
		installed.Or(bit)
	}
	return heapranges.Enabled()
}

// WrapBeforeHandle preserves the tracer return values and binds the request owner.
func WrapBeforeHandle(cfg *httptrace.ServeConfig, w http.ResponseWriter, r *http.Request) (rw http.ResponseWriter, rt *http.Request, after func(), handled bool) {
	heapranges.SetGoroutineToken(9)
	rw, rt, after, handled = httptrace.BeforeHandle(cfg, w, r)
	func() {
		defer heapranges.Recover("request owner: BeforeHandle")
		if rt == nil {
			return
		}
		span, _ := tracer.SpanFromContext(rt.Context())
		ctx := bind(rt.Context(), r, span)
		if ctx != rt.Context() {
			rt = rt.WithContext(ctx)
		}
	}()
	return
}

// WrapStartRequestSpan preserves the tracer return values and binds the request owner.
func WrapStartRequestSpan(r *http.Request, opts ...tracer.StartSpanOption) (span *tracer.Span, ctx context.Context, finish httptrace.FinishSpanFunc) {
	heapranges.SetGoroutineToken(10)
	span, ctx, finish = httptrace.StartRequestSpan(r, opts...)
	func() {
		defer heapranges.Recover("request owner: StartRequestSpan")
		ctx = bind(ctx, r, span)
	}()
	return
}

func bind(ctx context.Context, r *http.Request, span *tracer.Span) context.Context {
	if ctx == nil || r == nil || span == nil || span.Context() == nil {
		heapranges.SetGoroutineOwner(heapranges.NoOwner)
		return ctx
	}
	uri := unsafe.StringData(r.RequestURI) //nolint:gosec // The handle keeps only an identity, never dereferences it.
	if existing, ok := ctx.Value(contextKey{}).(requestHandle); ok {
		if uri != nil && existing.uri == uri {
			if t := globalTable.Load(); t != nil {
				if t.pin(existing.owner) != nil {
					t.unpin(existing.owner)
					heapranges.SetGoroutineOwner(existing.owner)
					return ctx
				}
			}
		}
		ctx = context.WithValue(ctx, contextKey{}, requestHandle{})
	}
	heapranges.SetGoroutineOwner(heapranges.NoOwner)
	if !spans.SamplingDecision(span) {
		return ctx
	}
	owner := Start(span, span.Context().SpanID())
	if owner == heapranges.NoOwner {
		return ctx
	}
	t := globalTable.Load()
	if t == nil || t.pin(owner) == nil {
		return ctx
	}
	t.unpin(owner)
	telemetry.TaintedRequests.Add(1)
	heapranges.SetGoroutineOwner(owner)
	t.labelRequest(owner, r)
	return context.WithValue(ctx, contextKey{}, requestHandle{owner: owner, uri: uri})
}

func finished(span *tracer.Span) {
	defer heapranges.Recover("request owner: span finish")
	if t := globalTable.Load(); t != nil && t.busy.Load() != 0 {
		if ctx := span.Context(); ctx != nil {
			t.finishSpan(span, ctx.SpanID())
		}
	}
	checkMissingWrapper(span)
}
