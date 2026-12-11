// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package ownertest

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/instrumentation/httptrace"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/taint"
)

func executedSources() map[constants.Origin]uint64 {
	counts := make(map[constants.Origin]uint64)
	for origin, counter := range telemetry.ExecutedSource.Each {
		counts[origin] = counter.Load()
	}
	return counts
}

func droppedTaint() [len(telemetry.TaintDropped)]uint64 {
	var counts [len(telemetry.TaintDropped)]uint64
	for i := range counts {
		counts[i] = telemetry.TaintDropped[i].Load()
	}
	return counts
}

// TestExecutedSourceCountsEachCall checks the executed source metric with the real hooks and the public source
// functions: each call in an analyzed request adds 1, also for a value that gets no label.
func TestExecutedSourceCountsEachCall(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	// step runs calls, then checks what they added to the executed sources and that no label was dropped.
	step := func(name string, want map[constants.Origin]uint64, calls func()) {
		t.Helper()
		sources, dropped := executedSources(), droppedTaint()
		calls()
		for origin, count := range executedSources() {
			if got := count - sources[origin]; got != want[origin] {
				t.Errorf("%s: %d executed sources of %v, want %d", name, got, origin, want[origin])
			}
		}
		if got := droppedTaint(); got != dropped {
			t.Errorf("%s: the drop counters changed from %v to %v", name, dropped, got)
		}
	}
	elsewhere := func(calls func()) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			calls()
		}()
		<-done
	}

	request := httptest.NewRequest(http.MethodGet, "/users?one=1&empty=", nil)
	request.Header.Set("Cookie", "c=1")
	_, r, finish, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), request)
	ctx := r.Context()
	query := r.URL.Query()
	clean := url.Values{"key": {strings.Clone("clean-value")}}
	const parameter, cookie, pathParameter, body = constants.OriginHttpRequestParameter, constants.OriginHttpRequestCookieValue, constants.OriginHttpRequestPathParameter, constants.OriginHttpRequestBody

	step("accessors on values that get no label", map[constants.Origin]uint64{parameter: 9, cookie: 3, pathParameter: 1}, func() {
		for _, key := range []string{"one", "empty", "missing"} {
			if query.Get(key) != r.FormValue(key) {
				t.Errorf("the 2 accessors return different values for %q", key)
			}
		}
		// A value that the application built has no label, and the call is in an analyzed request.
		_, _, _ = clean.Get("key"), clean.Get("key"), clean.Get("missing")
		if found, err := r.Cookie("c"); err != nil || found.Value != "1" || len(r.Cookies()) != 1 || len(r.CookiesNamed("c")) != 1 {
			t.Errorf("cookie %v: %v", found, err)
		}
		// A cookie that the request does not have gives no value to the application.
		if _, err := r.Cookie("missing"); err == nil || len(r.CookiesNamed("missing")) != 0 {
			t.Error("the request has a cookie that was not sent")
		}
		_ = r.PathValue("missing")
	})
	step("manual sources on values that get no label", map[constants.Origin]uint64{parameter: 2, body: 3}, func() {
		labelled := taint.TaintString(ctx, strings.Clone("v")[:1], taint.OriginHTTPRequestParameter, "key") ||
			taint.TaintString(ctx, "", taint.OriginHTTPRequestParameter, "key") ||
			taint.TaintBytes(ctx, []byte("b"), taint.OriginHTTPRequestBody, "") ||
			taint.TaintBytes(ctx, nil, taint.OriginHTTPRequestBody, "") ||
			taint.TaintBytes(ctx, make([]byte, 64<<10+1), taint.OriginHTTPRequestBody, "")
		if labelled {
			t.Error("a value that is too short or too long got a label")
		}
	})
	step("a manual source with an origin that is not known", nil, func() {
		if taint.TaintString(ctx, strings.Clone("value"), taint.Origin("unknown"), "") || taint.TaintBytes(ctx, []byte("value"), taint.Origin("unknown"), "") {
			t.Error("a value with an origin that is not known got a label")
		}
	})
	step("no request owner", nil, func() {
		elsewhere(func() {
			_, _ = clean.Get("key"), query.Get("missing")
			background := context.Background()
			if taint.TaintString(background, strings.Clone("v")[:1], taint.OriginHTTPRequestParameter, "key") || taint.TaintBytes(background, []byte("b"), taint.OriginHTTPRequestBody, "") {
				t.Error("a call with no request owner gave a label")
			}
		})
	})
	finish()
	step("a request owner that ended", nil, func() {
		_, _, _ = r.FormValue("one"), r.PathValue("missing"), clean.Get("key")
		if taint.TaintString(ctx, strings.Clone("v")[:1], taint.OriginHTTPRequestParameter, "key") || taint.TaintBytes(ctx, []byte("b"), taint.OriginHTTPRequestBody, "") {
			t.Error("a call for a request that ended gave a label")
		}
		elsewhere(func() {
			if _, err := r.Cookie("c"); err != nil {
				t.Error(err)
			}
		})
	})
}

// TestExecutedSourceCountsOneBodyForEachRequest reads a request body through the real Read hook.
func TestExecutedSourceCountsOneBodyForEachRequest(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	bodies := func() uint64 { return telemetry.ExecutedSource.HttpRequestBody.Load() }
	const content = "0123456789abcdef"
	server := httptest.NewServer(servedByTracer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		before := bodies()
		if n, err := r.Body.Read(nil); n != 0 || err != nil {
			t.Errorf("a read of 0 bytes returned %d, %v", n, err)
		}
		if got := bodies() - before; got != 0 {
			t.Errorf("a read of 0 bytes counted %d body sources, want 0", got)
		}
		var read strings.Builder
		reads := 0
		for buffer := make([]byte, 4); ; {
			n, err := r.Body.Read(buffer)
			read.Write(buffer[:n])
			if n != 0 {
				reads++
			}
			if err != nil {
				if err != io.EOF {
					t.Error(err)
				}
				break
			}
		}
		if read.String() != content || reads < 3 {
			t.Errorf("%d reads returned %q", reads, read.String())
		}
		if got := bodies() - before; got != 1 {
			t.Errorf("%d reads of one body counted %d body sources, want 1", reads, got)
		}
	}), nil))
	defer server.Close()
	before := bodies()
	post(t, server.URL+"/", content, nil)
	post(t, server.URL+"/", content, nil)
	if got := bodies() - before; got != 2 {
		t.Errorf("2 requests counted %d body sources, want 2", got)
	}
}
