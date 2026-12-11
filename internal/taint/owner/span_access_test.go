// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestSpanAccessPinsOwnerUntilCallbackReturns(t *testing.T) {
	table := newTable(1, fake().backend())
	span := testSpan(1)
	handle := table.startSpan(span, 1)
	called := false
	table.withSpan(handle, func(got *tracer.Span) {
		called = true
		if got != span {
			t.Fatal("incorrect span")
		}
		table.finishSpan(span, 1)
		if next := table.startSpan(testSpan(2), 2); next != 0 {
			t.Fatal("closed owner was reused while pinned")
		}
	})
	if !called {
		t.Fatal("callback was not called")
	}
	table.withSpan(handle, func(*tracer.Span) { t.Fatal("stale owner was accepted") })
	nextSpan := testSpan(3)
	if next := table.startSpan(nextSpan, 3); next == 0 || next == handle {
		t.Fatal("owner was not released after callback")
	}
	table.finishSpan(nextSpan, 3)
}

func TestSpanAccessDoesNotCountDroppedTaint(t *testing.T) {
	stale, busy := &telemetry.TaintDropped[telemetry.OwnerStale], &telemetry.TaintDropped[telemetry.OwnerBusy]
	staleBefore, busyBefore := stale.Load(), busy.Load()
	refuse := func(*tracer.Span) { t.Fatal("an owner that cannot be used was accepted") }

	table := newTable(1, fake().backend())
	if got := table.withSpan(heapranges.NoOwner, refuse); got != nil {
		t.Fatal("a call with no request owner returned a drop counter")
	}
	handle := table.startSpan(testSpan(1), 1)
	table.finishSpan(testSpan(1), 1)
	if got := table.withSpan(handle, refuse); got != stale {
		t.Fatal("a stale handle did not return the stale-owner counter")
	}
	if got := table.withSpan(heapranges.OwnerOf(7, 1), refuse); got != stale {
		t.Fatal("a handle outside the table did not return the stale-owner counter")
	}

	handle = table.startSpan(testSpan(2), 2)
	table.slots[0].state.Add(maxPins * pinUnit)
	if got := table.withSpan(handle, refuse); got != busy {
		t.Fatal("a handle with no free pin did not return the busy-owner counter")
	}
	table.slots[0].state.Add(^(maxPins*pinUnit - 1))
	table.withSpan(handle, func(*tracer.Span) {
		table.finishSpan(testSpan(2), 2)
		if got := table.withSpan(handle, refuse); got != busy {
			t.Fatal("a closing handle did not return the busy-owner counter")
		}
	})

	if got := stale.Load() - staleBefore; got != 0 {
		t.Errorf("stale-owner drops = %d, want 0 for calls with no taint", got)
	}
	if got := busy.Load() - busyBefore; got != 0 {
		t.Errorf("busy-owner drops = %d, want 0 for calls with no taint", got)
	}
	if table.pin(handle) != nil || stale.Load()-staleBefore != 1 {
		t.Error("a taint operation on a stale handle was not counted")
	}
}
