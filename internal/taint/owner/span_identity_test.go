// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)

func TestFinishPreservesOtherRequestWithSameSpanID(t *testing.T) {
	mock := mocktracer.Start()
	defer mock.Stop()
	first := tracer.StartSpan("first", tracer.WithSpanID(42))
	second := tracer.StartSpan("second", tracer.WithSpanID(42))
	if first == second || first.Context().SpanID() != second.Context().SpanID() {
		t.Fatal("test requires distinct spans with the same ID")
	}
	defer first.Finish()
	defer second.Finish()
	table := newTable(2, fake().backend())
	a := table.startSpan(first, first.Context().SpanID())
	b := table.startSpan(second, second.Context().SpanID())
	if a == 0 || b == 0 || a == b {
		t.Fatal("test requires two live request owners")
	}
	table.finishSpan(first, 43)
	if table.pin(a) == nil {
		t.Fatal("wrong span ID closed the owner")
	}
	table.unpin(a)
	table.finishSpan(first, first.Context().SpanID())
	if table.pin(b) == nil {
		t.Fatal("finishing the first span closed the second request owner")
	}
	table.unpin(b)
	table.finishSpan(second, second.Context().SpanID())
	for i := range table.slots {
		if table.slots[i].spanID.Load() != 0 || table.slots[i].serverSpan.Load() != nil {
			t.Fatal("span identity was retained")
		}
	}
	if table.startSpan(nil, 42) != 0 || table.startSpan(first, 0) != 0 {
		t.Fatal("invalid span identity claimed an owner")
	}
}
