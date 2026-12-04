// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package ownertest

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/instrumentation/httptrace"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	"github.com/DataDog/dd-iast-go/taint"
)

type propagatedRequest struct {
	ctx   context.Context
	value []byte
	name  string
	err   error
}

func TestRequestOwnerPropagatesToBytes(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	requests := make(chan propagatedRequest, 2)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, traced, finish, _ := httptrace.BeforeHandle(nil, w, r)
		defer finish()
		name := r.URL.Path
		value := strings.Clone("request-source-" + name)
		result := propagatedRequest{ctx: traced.Context(), name: name}
		if heapranges.GoroutineOwner() == heapranges.NoOwner {
			result.err = fmt.Errorf("request %s has no goroutine owner", name)
		} else if !taint.TaintString(result.ctx, value, taint.OriginHTTPRequestQuery, name) {
			result.err = fmt.Errorf("request %s did not label its source", name)
		} else {
			result.value = []byte(value)
		}
		requests <- result
		<-release
	}))
	defer server.Close()
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	clientErrors := make(chan error, 2)
	start := func(path string) {
		go func() {
			response, err := server.Client().Get(server.URL + path)
			if err == nil {
				err = response.Body.Close()
			}
			clientErrors <- err
		}()
	}
	start("/first")
	first := <-requests
	start("/second")
	second := <-requests
	for _, request := range []propagatedRequest{first, second} {
		if request.err != nil {
			t.Fatal(request.err)
		}
		segments := owner.Attribute(request.ctx, unsafe.Pointer(unsafe.SliceData(request.value)), uintptr(len(request.value)), nil) //nolint:gosec // KeepAlive preserves the slice during the call.
		if len(segments) != 1 || !segments[0].Known || segments[0].Source.Name != request.name || segments[0].Source.Value != string(request.value) {
			t.Fatalf("request %s has wrong attribution: %+v", request.name, segments)
		}
		runtime.KeepAlive(request.value)
	}
	if taint.IsTaintedBytes(first.ctx, second.value) || taint.IsTaintedBytes(second.ctx, first.value) {
		t.Fatal("a request attributed bytes from another request")
	}
	releaseOnce.Do(func() { close(release) })
	for range 2 {
		if err := <-clientErrors; err != nil {
			t.Fatal(err)
		}
	}
}
