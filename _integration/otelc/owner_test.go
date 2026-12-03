// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"context"
	"crypto/md5" //nolint:gosec // This test checks weak hash findings.
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/spans"
	"github.com/DataDog/dd-iast-go/taint"
	chitrace "github.com/DataDog/dd-trace-go/contrib/go-chi/chi.v5/v2"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
	"github.com/go-chi/chi/v5"
)

func TestChiInsideTracedHTTPReusesOwner(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	if os.Getenv("OWNER_NESTED_CHILD") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestChiInsideTracedHTTPReusesOwner$") //nolint:gosec // The executable is the test binary.
		cmd.Env = append(os.Environ(), "OWNER_NESTED_CHILD=1", "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child: %v\n%s", err, out)
		}
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	type key struct{}
	result := make(chan bool, 2)
	router := chi.NewRouter()
	router.Use(chitrace.Middleware())
	router.Get("/", func(_ http.ResponseWriter, r *http.Request) {
		value, _ := r.Context().Value(key{}).(string)
		result <- taint.IsTaintedString(r.Context(), value)
	})
	outer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value := strings.Clone("nested-input")
		if !taint.TaintString(r.Context(), value, taint.OriginHTTPRequestQuery, "value") {
			result <- false
			return
		}
		router.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), key{}, value)))
		if !taint.IsTaintedString(r.Context(), value) {
			result <- false
		}
	})
	server := httptest.NewServer(httptrace.WrapHandler(outer, "test", "test"))
	defer server.Close()
	response, err := http.Get(server.URL) //nolint:noctx // The test uses a local server.
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if !<-result {
		t.Fatal("nested chi handler did not reuse the HTTP owner")
	}
	select {
	case ok := <-result:
		if !ok {
			t.Fatal("chi finish closed the HTTP owner")
		}
	default:
	}
}

func TestSampledOutRequestsUseNoSlot(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	mode := os.Getenv("OWNER_INTEGRATION_CHILD")
	if mode == "" {
		for _, mode := range []string{"http", "chi"} {
			t.Run(mode, func(t *testing.T) {
				cmd := exec.Command(os.Args[0], "-test.run=^TestSampledOutRequestsUseNoSlot$") //nolint:gosec // The executable is the test binary.
				cmd.Env = append(os.Environ(), "OWNER_INTEGRATION_CHILD="+mode, "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=50", "DD_IAST_MAX_CONCURRENT_REQUESTS=2")
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("child: %v\n%s", err, out)
				}
			})
		}
		return
	}
	config.RequestSamplingPct, config.MaxConcurrentRequests = 50, 2
	mock := mocktracer.Start()
	defer mock.Stop()
	var sampled, omitted []uint64
	for id := uint64(1); len(sampled) < 2 || len(omitted) < 2; id++ {
		span := tracer.StartSpan("classify", tracer.WithSpanID(id))
		selected := spans.SamplingDecision(span)
		span.Finish()
		if selected && len(sampled) < 2 {
			sampled = append(sampled, id)
		}
		if !selected && len(omitted) < 2 {
			omitted = append(omitted, id)
		}
	}
	type result struct{ owner, annotation, finding bool }
	results := make(chan result, 4)
	release := make(chan struct{})
	router := http.NewServeMux()
	for _, id := range append(omitted, sampled...) {
		endpoint := fmt.Sprintf("/%d", id)
		handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			span, _ := tracer.SpanFromContext(r.Context())
			value := strings.Clone("input-value")
			owner := taint.TaintString(r.Context(), value, taint.OriginHTTPRequestQuery, "value")
			_ = md5.Sum([]byte("weak")) //nolint:gosec // This test checks weak hash findings.
			annotation := spans.AnnotationFor(span)
			annotation.RLock()
			results <- result{owner, annotation.Sampled, len(annotation.Vulnerabilities) != 0}
			annotation.RUnlock()
			<-release
		})
		var wrapped http.Handler
		if mode == "http" {
			wrapped = httptrace.WrapHandler(handler, "test", "test", httptrace.WithSpanOptions(tracer.WithSpanID(id)))
		} else {
			c := chi.NewRouter()
			c.Use(chitrace.Middleware(chitrace.WithSpanOptions(tracer.WithSpanID(id))))
			c.Handle(endpoint, handler)
			wrapped = c
		}
		router.Handle(endpoint, wrapped)
	}
	server := httptest.NewServer(router)
	defer server.Close()
	done := make(chan error, 4)
	for _, id := range append(omitted, sampled...) {
		go func() {
			response, err := http.Get(fmt.Sprintf("%s/%d", server.URL, id)) //nolint:noctx // The test uses a local server.
			if err == nil {
				err = response.Body.Close()
			}
			done <- err
		}()
		got := <-results
		want := id == sampled[0] || id == sampled[1]
		if got.owner != want || got.annotation != want || got.finding != want {
			close(release)
			t.Fatalf("span %d: sampled %v, got %+v", id, want, got)
		}
	}
	close(release)
	for range 4 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}
