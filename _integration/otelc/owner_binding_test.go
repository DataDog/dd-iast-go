// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/spans"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)

// checkMarkers checks that the span has exactly one SQL injection finding for each marker, that the only tainted
// part of each finding is its marker, with the query parameter "id" as its source, and that the event has no
// other source.
func checkMarkers(t *testing.T, name string, span sentSpan, markers ...string) {
	t.Helper()
	event, _ := span.event(t)
	findings := findingsOf(event, constants.VulnerabilityTypeSqlInjection)
	if len(findings) != len(markers) || len(event.Sources) != len(markers) {
		t.Errorf("%s: %d findings and %d sources, want %d of each: %+v", name, len(findings), len(event.Sources), len(markers), event)
		return
	}
	for _, marker := range markers {
		found := false
		for _, finding := range findings {
			text, parts := evidenceOf(event, finding)
			if text != queryPrefix+marker+querySuffix {
				continue
			}
			found = true
			if want := (taintedPart{value: marker, origin: constants.OriginHttpRequestParameter, name: "id", source: marker}); len(parts) != 1 || parts[0] != want {
				t.Errorf("%s: tainted parts %+v, want %+v", name, parts, want)
			}
		}
		if !found {
			t.Errorf("%s: no finding for the marker %q: %+v", name, marker, event)
		}
	}
}

// checkNoEvent checks that the span has no IAST event, and that it does not say that the request was analyzed.
func checkNoEvent(t *testing.T, name string, span sentSpan) {
	t.Helper()
	if event, ok := span.event(t); ok {
		t.Errorf("%s: the span of a request that is not analyzed has an event: %+v", name, event)
	}
	if enabled := span.metrics[spans.SpanTagEnabled]; enabled != 0 {
		t.Errorf("%s: %s is %v, want 0 or no value", name, spans.SpanTagEnabled, enabled)
	}
}

var nextSpanID atomic.Uint64

// classifiedSpanID returns a new span identifier that the request sampling selects, or does not select.
func classifiedSpanID(t *testing.T, sampled bool) uint64 {
	t.Helper()
	for range 1000 {
		id := nextSpanID.Add(1) + 1000
		span := tracer.StartSpan("classify", tracer.WithSpanID(id))
		selected := spans.SamplingDecision(span)
		span.Finish()
		if selected == sampled {
			return id
		}
	}
	t.Fatalf("no span identifier with the sampling decision %t in 1000 identifiers", sampled)
	return 0
}

// meet lets 2 handlers wait until both of them hold their request.
type meet struct {
	arrived chan struct{}
	proceed chan struct{}
}

func newMeet() *meet { return &meet{arrived: make(chan struct{}, 2), proceed: make(chan struct{})} }

func (m *meet) wait() {
	m.arrived <- struct{}{}
	select {
	case <-m.proceed:
	case <-time.After(30 * time.Second):
	}
}

// both sends the 2 requests at the same time, and releases their handlers when both hold their request.
func (m *meet) both(t *testing.T, tr transport, first, second request) {
	t.Helper()
	done := make(chan error, 2)
	for _, r := range []request{first, second} {
		go func() {
			_, err := tr.send(r)
			done <- err
		}()
	}
	for range 2 {
		select {
		case <-m.arrived:
		case err := <-done:
			close(m.proceed)
			t.Fatalf("a request ended before both handlers ran: %v", err)
		case <-time.After(30 * time.Second):
			close(m.proceed)
			t.Fatal("the 2 handlers did not run at the same time")
		}
	}
	close(m.proceed)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

// forwarding returns a traced handler that sends its own marker to the sink, then builds a new request with
// the inner marker and serves it with another traced handler. The inner marker is not request data.
func forwarding(db *sql.DB, failed *problems, innerMarker string, opts ...httptrace.Option) http.Handler {
	inner := httptrace.WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		runQuery(r.Context(), db, r.URL.Query().Get("id"))
	}), "test", "inner")
	return httptrace.WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		runQuery(r.Context(), db, r.URL.Query().Get("id"))
		// The target is a new string on the heap: the marker is not a constant.
		request, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "/inner?id="+innerMarker, nil)
		if err != nil {
			failed.add("%s: %v", name, err)
			return
		}
		inner.ServeHTTP(httptest.NewRecorder(), request)
	}), "test", "outer", opts...)
}

func TestOneOwnerPerIncomingRequest(t *testing.T) {
	env := []string{"DD_IAST_REDACTION_ENABLED=false", "DD_IAST_DEDUPLICATION_ENABLED=false", "DD_TRACE_INFERRED_PROXY_SERVICES_ENABLED=true"}
	switch childMode(t) {
	case "":
		runChild(t, "all", env...)
		runChild(t, "half", append(env, "DD_IAST_REQUEST_SAMPLING=50")...)
	case "all":
		ownerForEachRequest(t)
	case "half":
		ownerWithPartialSampling(t)
	}
}

func ownerForEachRequest(t *testing.T) {
	db := sourcesDB(t)
	var failed problems
	sink := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		tagCase(r, r.Header.Get("X-Case"))
		runQuery(r.Context(), db, r.URL.Query().Get("id"))
	})
	a := startAgent(t, true)
	var checks []func(sent []sentSpan)
	for _, http2 := range []bool{false, true} {
		mux := http.NewServeMux()
		mux.Handle("/sink", httptrace.WrapHandler(sink, "test", "sink"))

		// 2 requests at the same time, under one span of this process.
		local := tracer.StartSpan("local-parent")
		together := newMeet()
		held := httptrace.WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			marker := r.URL.Query().Get("id")
			together.wait()
			runQuery(r.Context(), db, marker)
		}), "test", "local-child")
		mux.HandleFunc("/local-parent", func(w http.ResponseWriter, r *http.Request) {
			held.ServeHTTP(w, r.WithContext(tracer.ContextWithSpan(r.Context(), local)))
		})

		innerMarker := "inner-marker-" + map[bool]string{false: "http1", true: "http2"}[http2]
		mux.Handle("/forward", forwarding(db, &failed, innerMarker))

		// The same request goes to a second traced handler.
		type key struct{}
		nested := httptrace.WrapHandler(sink, "test", "nested")
		mux.Handle("/api/again/", httptrace.WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Header.Get("X-Variant") {
			case "with-context":
				nested.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), key{}, true)))
			case "clone":
				nested.ServeHTTP(w, r.Clone(r.Context()))
			case "strip-prefix":
				http.StripPrefix("/api", nested).ServeHTTP(w, r)
			default:
				failed.add("%s: unknown variant", r.Header.Get("X-Case"))
			}
		}), "test", "again"))

		tr := serve(t, mux, http2)
		name := func(scenario string) string { return tr.name + "/" + scenario }
		marker := func(scenario string) string { return scenario + "-marker-" + tr.name }

		tr.do(t, request{target: "/sink?id=" + marker("proxy"), headers: map[string]string{
			"X-Case": name("proxy"), "X-Dd-Proxy": "aws-apigateway", "X-Dd-Proxy-Request-Time-Ms": strconv.FormatInt(time.Now().UnixMilli(), 10),
			"X-Dd-Proxy-Path": "/sink", "X-Dd-Proxy-Httpmethod": "GET", "X-Dd-Proxy-Domain-Name": "example.test", "X-Dd-Proxy-Stage": "test",
		}})
		checks = append(checks, func(sent []sentSpan) {
			root := spanOf(t, sent, name("proxy"))
			children := 0
			for _, span := range sent {
				if span.parent == root.id && span.name == "http.request" {
					children++
				}
			}
			if root.name != "aws.apigateway" || root.parent != 0 || children != 1 {
				t.Errorf("%s: the root span is %q with %d server spans below it, want the inferred proxy span with 1", name("proxy"), root.name, children)
			}
			checkMarkers(t, name("proxy"), root, marker("proxy"))
		})

		const remoteParent = 7654321
		tr.do(t, request{target: "/sink?id=" + marker("remote"), headers: map[string]string{
			"X-Case": name("remote"), "X-Datadog-Trace-Id": "1234567", "X-Datadog-Parent-Id": strconv.Itoa(remoteParent), "X-Datadog-Sampling-Priority": "1",
		}})
		checks = append(checks, func(sent []sentSpan) {
			span := spanOf(t, sent, name("remote"))
			if span.parent != remoteParent {
				t.Errorf("%s: the parent of the server span is %d, want the remote parent %d", name("remote"), span.parent, remoteParent)
			}
			checkMarkers(t, name("remote"), span, marker("remote"))
		})

		local.SetTag(caseTag, name("local"))
		// The reports can be right when 2 requests share one owner: the count of owners proves that each
		// request got its own.
		owners := telemetry.TaintedRequests.Load()
		together.both(t, tr, request{target: "/local-parent?id=" + marker("local-first")}, request{target: "/local-parent?id=" + marker("local-second")})
		if bound := telemetry.TaintedRequests.Load() - owners; bound != 2 {
			t.Errorf("%s: %d requests got an owner, want 2", name("local"), bound)
		}
		local.Finish()
		checks = append(checks, func(sent []sentSpan) {
			checkMarkers(t, name("local"), spanOf(t, sent, name("local")), marker("local-first"), marker("local-second"))
		})

		owners = telemetry.TaintedRequests.Load()
		tr.do(t, request{target: "/forward?id=" + marker("outer"), headers: map[string]string{"X-Case": name("forward")}})
		if bound := telemetry.TaintedRequests.Load() - owners; bound != 2 {
			t.Errorf("%s: %d requests got an owner, want 2: the outer request and the inner request", name("forward"), bound)
		}
		checks = append(checks, func(sent []sentSpan) {
			checkMarkers(t, name("forward"), spanOf(t, sent, name("forward")), marker("outer"), innerMarker)
		})

		for _, variant := range []string{"with-context", "clone", "strip-prefix"} {
			before := telemetry.TaintedRequests.Load()
			tr.do(t, request{target: "/api/again/?id=" + marker(variant), headers: map[string]string{"X-Case": name(variant), "X-Variant": variant}})
			if bound := telemetry.TaintedRequests.Load() - before; bound != 1 {
				t.Errorf("%s: %d requests got an owner, want 1", name(variant), bound)
			}
			checks = append(checks, func(sent []sentSpan) {
				checkMarkers(t, name(variant), spanOf(t, sent, name(variant)), marker(variant))
			})
		}
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	for _, check := range checks {
		check(sent)
	}
}

func ownerWithPartialSampling(t *testing.T) {
	// The package of the common checks, which this test binary links, sets the sampling to 100 when it starts.
	config.RequestSamplingPct = 50
	db := sourcesDB(t)
	var failed problems
	a := startAgent(t, true)
	var checks []func(sent []sentSpan)
	for _, http2 := range []bool{false, true} {
		mux := http.NewServeMux()
		together := newMeet()
		innerMarker := "inner-marker-" + map[bool]string{false: "http1", true: "http2"}[http2]
		for _, sampled := range []bool{true, false} {
			held := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				tagCase(r, r.Header.Get("X-Case"))
				marker := r.URL.Query().Get("id")
				together.wait()
				runQuery(r.Context(), db, marker)
			})
			options := httptrace.WithSpanOptions(tracer.WithSpanID(classifiedSpanID(t, sampled)))
			mux.Handle(fmt.Sprintf("/held/%t", sampled), httptrace.WrapHandler(held, "test", "held", options))
			mux.Handle(fmt.Sprintf("/forward/%t", sampled), forwarding(db, &failed, innerMarker, httptrace.WithSpanOptions(tracer.WithSpanID(classifiedSpanID(t, sampled)))))
		}
		tr := serve(t, mux, http2)
		name := func(scenario string) string { return tr.name + "/" + scenario }
		marker := func(scenario string) string { return scenario + "-marker-" + tr.name }

		together.both(t, tr,
			request{target: "/held/true?id=" + marker("sampled"), headers: map[string]string{"X-Case": name("sampled")}},
			request{target: "/held/false?id=" + marker("sampled-out"), headers: map[string]string{"X-Case": name("sampled-out")}})
		owners := telemetry.TaintedRequests.Load()
		tr.do(t, request{target: "/forward/true?id=" + marker("outer"), headers: map[string]string{"X-Case": name("forward")}})
		if bound := telemetry.TaintedRequests.Load() - owners; bound != 2 {
			t.Errorf("%s: %d requests got an owner, want 2: the outer request and the inner request", name("forward"), bound)
		}
		owners = telemetry.TaintedRequests.Load()
		tr.do(t, request{target: "/forward/false?id=" + marker("outer-out"), headers: map[string]string{"X-Case": name("forward-out")}})
		if bound := telemetry.TaintedRequests.Load() - owners; bound != 0 {
			t.Errorf("%s: %d requests got an owner, want 0", name("forward-out"), bound)
		}
		checks = append(checks, func(sent []sentSpan) {
			checkMarkers(t, name("sampled"), spanOf(t, sent, name("sampled")), marker("sampled"))
			checkNoEvent(t, name("sampled-out"), spanOf(t, sent, name("sampled-out")))
			checkMarkers(t, name("forward"), spanOf(t, sent, name("forward")), marker("outer"), innerMarker)
			checkNoEvent(t, name("forward-out"), spanOf(t, sent, name("forward-out")))
		})
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	for _, check := range checks {
		check(sent)
	}
}
