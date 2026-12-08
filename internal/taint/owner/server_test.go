// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestWrapperInstallationIsConcurrent(t *testing.T) {
	previous := installed.Swap(0)
	t.Cleanup(func() { installed.Store(previous) })
	var workers sync.WaitGroup
	for i := range 100 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			EnterServerWrapper(uint8(9 + i%2))
		}()
	}
	workers.Wait()
	if installed.Load() != 3 {
		t.Fatalf("installed bits = %d, want 3", installed.Load())
	}
}

func TestBindRejectsMissingRequestData(t *testing.T) {
	ctx := context.Background()
	span := testSpan(1)
	request := &http.Request{}
	for _, tc := range []struct {
		ctx  context.Context
		req  *http.Request
		span *tracer.Span
	}{
		{nil, request, span},
		{ctx, nil, span},
		{ctx, request, nil},
	} {
		if got := bind(tc.ctx, tc.req, tc.span); got != tc.ctx {
			t.Fatal("invalid request changed its context")
		}
	}
}

func TestInvalidOwnerHandles(t *testing.T) {
	if Start(nil, 1) != heapranges.NoOwner || Start(testSpan(1), 0) != heapranges.NoOwner {
		t.Fatal("invalid span created an owner")
	}
	table := newTable(1, fake().backend())
	for _, handle := range []heapranges.Owner{heapranges.OwnerOf(1, 1), heapranges.OwnerOf(0, 0)} {
		if table.pin(handle) != nil {
			t.Fatal("invalid owner was pinned")
		}
		table.close(handle)
	}
	table.close(heapranges.NoOwner)
	owner := table.start(1)
	table.unpin(owner)
	if table.pin(owner) == nil {
		t.Fatal("unpin without a pin changed the owner")
	}
	table.unpin(owner)
	table.finish(1)
}
