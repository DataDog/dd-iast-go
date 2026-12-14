// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package spans_test

import (
	"runtime/debug"
	"sync/atomic"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/spans"
	"github.com/DataDog/dd-iast-go/internal/vulnerability"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)

func TestAnnotationForDoesNotStoreWithoutCapacity(t *testing.T) {
	configure(t, 0, 100)

	mockTracer := mocktracer.Start()
	t.Cleanup(mockTracer.Stop)
	span := tracer.StartSpan("test")
	t.Cleanup(func() { span.Finish() })

	first := spans.AnnotationFor(span)
	second := spans.AnnotationFor(span)
	if first == second {
		t.Fatal("AnnotationFor() reused an annotation with no request capacity")
	}
	if first.Sampled || second.Sampled {
		t.Error("AnnotationFor() sampled an annotation with no request capacity")
	}
	spans.Finished(span)
}

func TestAnnotationForReusesStoredAnnotation(t *testing.T) {
	configure(t, 1, 100)

	mockTracer := mocktracer.Start()
	t.Cleanup(mockTracer.Stop)
	span := tracer.StartSpan("test")
	t.Cleanup(func() { span.Finish() })

	first := spans.AnnotationFor(span)
	second := spans.AnnotationFor(span)
	if first != second {
		t.Fatal("AnnotationFor() did not reuse a stored annotation")
	}
	spans.Finished(span)
}

func asanBuild() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, setting := range info.Settings {
		if setting.Key == "-asan" && setting.Value == "true" {
			return true
		}
	}
	return false
}

func TestRecordSinkWithFullStoreStoresNothing(t *testing.T) {
	configure(t, 1, 100)

	mockTracer := mocktracer.Start()
	t.Cleanup(mockTracer.Stop)
	holder := tracer.StartSpan("holder")
	t.Cleanup(func() { holder.Finish() })
	if !spans.AnnotationFor(holder).Sampled {
		t.Fatal("the first request did not get the only unit of capacity")
	}
	span := tracer.StartSpan("test")
	t.Cleanup(func() { span.Finish() })
	if spans.AnnotationFor(span).Sampled {
		t.Fatal("the store is not full")
	}
	entries, open := spans.StoreStateForTest()

	var executed atomic.Uint64
	allocations := testing.AllocsPerRun(100, func() {
		if !vulnerability.RecordSink(span, &executed) {
			t.Fatal("RecordSink() refused a sampled request")
		}
	})
	// With -asan, the lookup in the xsync map allocates 1 time (0 times in other
	// builds): the allocation is in the instrumented map code, not in the lookup path.
	if allocations != 0 && !asanBuild() {
		t.Errorf("RecordSink() allocated %v times for each call with a full store", allocations)
	}
	if got := executed.Load(); got != 101 {
		t.Errorf("executed sinks = %d, want 101", got)
	}
	if gotEntries, gotOpen := spans.StoreStateForTest(); gotEntries != entries || gotOpen != open || spans.StoreSizeForTest() != 1 {
		t.Errorf("store changed: entries %d -> %d, open %d -> %d, size %d", entries, gotEntries, open, gotOpen, spans.StoreSizeForTest())
	}
	spans.Finished(span)
	spans.Finished(holder)
}

func TestAnalyzed(t *testing.T) {
	configure(t, 1, 100)

	mockTracer := mocktracer.Start()
	t.Cleanup(mockTracer.Stop)
	if sampled, closed := spans.Analyzed(nil); sampled || closed {
		t.Fatalf("Analyzed(nil) = %t, %t", sampled, closed)
	}
	span := tracer.StartSpan("test")
	t.Cleanup(func() { span.Finish() })
	if sampled, closed := spans.Analyzed(span); !sampled || closed {
		t.Fatalf("Analyzed() of a request with no annotation = %t, %t, want true, false", sampled, closed)
	}
	if spans.StoreSizeForTest() != 0 {
		t.Fatal("Analyzed() stored an annotation")
	}
	spans.AnnotationFor(span)
	if sampled, closed := spans.Analyzed(span); !sampled || closed {
		t.Fatalf("Analyzed() of an open request = %t, %t, want true, false", sampled, closed)
	}
	spans.Finished(span)
	if sampled, closed := spans.Analyzed(span); !sampled || !closed {
		t.Fatalf("Analyzed() of a finished request = %t, %t, want true, true", sampled, closed)
	}

	configure(t, 1, 0)
	unsampled := tracer.StartSpan("unsampled")
	t.Cleanup(func() { unsampled.Finish() })
	if sampled, closed := spans.Analyzed(unsampled); sampled || closed {
		t.Fatalf("Analyzed() of a request that is not sampled = %t, %t", sampled, closed)
	}
}
