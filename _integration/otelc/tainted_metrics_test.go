// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)

// taintedMetricValues keeps the strings of the test request on the heap.
var taintedMetricValues [3]string

// TestTaintedValueCount checks the counters of the "request.tainted" and "executed.tainted" metrics: a request
// that makes 3 more tainted values than a control request adds 3 more, and a request that is not analyzed adds 0.
// The child process has no telemetry client, so no heartbeat sets the counters to 0 during the test.
func TestTaintedValueCount(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "count", "DD_IAST_REQUEST_SAMPLING=50")
		return
	}
	// The package of the common checks, which this test binary links, sets the sampling to 100 when it starts.
	config.RequestSamplingPct = 50
	requestTainted, executedTainted := telemetry.RequestTainted.Load(), telemetry.ExecutedTainted.Load()
	t.Cleanup(func() {
		telemetry.RequestTainted.Store(requestTainted)
		telemetry.ExecutedTainted.Store(executedTainted)
	})
	startAgent(t, true)

	control := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_ = r.URL.Query().Get("q")
	})
	// Each result is longer than 32 bytes and is stored in a package variable: the runtime builds it on the heap.
	derived := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		taintedMetricValues[0] = "first-" + q
		taintedMetricValues[1] = q + "-second"
		taintedMetricValues[2] = q + q
	})
	// The owner of a request is cleaned when its span finishes, which the client does not see.
	finished := make(chan struct{}, 1)
	traced := func(handler http.Handler, sampled bool) http.Handler {
		wrapped := httptrace.WrapHandler(handler, "test", "test", httptrace.WithSpanOptions(tracer.WithSpanID(classifiedSpanID(t, sampled))))
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			wrapped.ServeHTTP(w, r)
			finished <- struct{}{}
		})
	}
	mux := http.NewServeMux()
	mux.Handle("/control", traced(control, true))
	mux.Handle("/derived", traced(derived, true))
	mux.Handle("/not-analyzed", traced(derived, false))
	tr := serve(t, mux, false)

	// measure returns the 2 counters after 1 request.
	measure := func(path string, analyzed bool) (uint64, uint64) {
		t.Helper()
		telemetry.RequestTainted.Store(0)
		telemetry.ExecutedTainted.Store(0)
		tr.do(t, request{target: path + "?q=" + strings.Repeat("tainted-", 5)})
		<-finished
		for deadline := time.Now().Add(5 * time.Second); analyzed && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if telemetry.RequestTainted.Load() != 0 && telemetry.ExecutedTainted.Load() != 0 {
				break
			}
		}
		return telemetry.RequestTainted.Load(), telemetry.ExecutedTainted.Load()
	}

	base, baseExecuted := measure("/control", true)
	if base == 0 {
		t.Fatal("the control request counted no tainted value: its request values have labels")
	}
	if baseExecuted != base {
		t.Errorf("the control request added %d to ExecutedTainted and %d to RequestTainted, want the same value", baseExecuted, base)
	}
	if again, _ := measure("/control", true); again != base {
		t.Errorf("the second control request counted %d tainted values, the first one %d", again, base)
	}
	got, gotExecuted := measure("/derived", true)
	if got != base+3 {
		t.Errorf("the request with 3 more tainted values counted %d, want %d (control) + 3", got, base)
	}
	if gotExecuted != got {
		t.Errorf("the request added %d to ExecutedTainted and %d to RequestTainted, want the same value", gotExecuted, got)
	}
	if got, gotExecuted := measure("/not-analyzed", false); got != 0 || gotExecuted != 0 {
		t.Errorf("a request that is not analyzed added %d to RequestTainted and %d to ExecutedTainted, want 0", got, gotExecuted)
	}
}
