// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package spans

import (
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)

func TestRegisterNilFinishObserver(t *testing.T) {
	previous := finishObserver.Load()
	t.Cleanup(func() { finishObserver.Store(previous) })
	mock := mocktracer.Start()
	defer mock.Stop()
	calls := 0
	RegisterFinishObserver(func(*tracer.Span) { calls++ })
	span := tracer.StartSpan("observer")
	Finished(span)
	if calls != 1 {
		t.Fatalf("observer calls = %d, want 1", calls)
	}
	RegisterFinishObserver(nil)
	Finished(span)
	if calls != 1 {
		t.Fatalf("observer called after removal: %d", calls)
	}
}
