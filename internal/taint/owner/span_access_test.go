// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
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
