// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"net/http"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	chitrace "github.com/DataDog/dd-trace-go/contrib/go-chi/chi.v5/v2"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/go-chi/chi/v5"
)

// chiRead is one way for a handler of a chi router to read the route parameter "id".
type chiRead struct {
	name string
	read func(r *http.Request) string
	// accessor is false for a read that calls no accessor of chi.
	accessor bool
}

// elsewhere runs read in a new goroutine, which has no request owner: only the context of the request gives
// the owner there.
func elsewhere(failed *problems, read func(r *http.Request) string) func(r *http.Request) string {
	return func(r *http.Request) string {
		result := make(chan string, 1)
		go func() {
			if heapranges.GoroutineOwner() != heapranges.NoOwner {
				failed.add("%s: the new goroutine has a request owner", r.Header.Get("X-Case"))
			}
			result <- read(r)
		}()
		return <-result
	}
}

func chiReads(failed *problems) []chiRead {
	urlParam := func(r *http.Request) string { return chi.URLParam(r, "id") }
	fromCtx := func(r *http.Request) string { return chi.URLParamFromCtx(r.Context(), "id") }
	return []chiRead{
		{name: "url-param", read: urlParam, accessor: true},
		{name: "url-param-from-ctx", read: fromCtx, accessor: true},
		{name: "context-url-param", read: func(r *http.Request) string { return chi.RouteContext(r.Context()).URLParam("id") }, accessor: true},
		{name: "url-param-elsewhere", read: elsewhere(failed, urlParam), accessor: true},
		{name: "url-param-from-ctx-elsewhere", read: elsewhere(failed, fromCtx), accessor: true},
		{name: "values", read: func(r *http.Request) string { return chi.RouteContext(r.Context()).URLParams.Values[0] }},
	}
}

// chiRouter returns a chi router with the dd-trace-go chi middleware. Each route sends the route parameter
// "id", which it gets with one read, to the SQL sink.
func chiRouter(t *testing.T, failed *problems) http.Handler {
	t.Helper()
	db := sourcesDB(t)
	router := chi.NewRouter()
	router.Use(chitrace.Middleware())
	for _, read := range chiReads(failed) {
		router.Get("/"+read.name+"/{id}", func(_ http.ResponseWriter, r *http.Request) {
			name := r.Header.Get("X-Case")
			tagCase(r, name)
			value := read.read(r)
			// The second read finds the origin of the first one, and it is still 1 more executed source.
			if want, again := r.Header.Get("X-Want"), read.read(r); value != want || again != want {
				failed.add("%s: the reads returned %q and %q, want %q", name, value, again, want)
			}
			if missing := chi.URLParam(r, "missing") + chi.URLParamFromCtx(r.Context(), "missing") + chi.RouteContext(r.Context()).URLParam("missing"); missing != "" {
				failed.add("%s: a route parameter that does not exist has the value %q", name, missing)
			}
			runQuery(r.Context(), db, value)
		})
	}
	return router
}

func TestChiRouteParameterSource(t *testing.T) {
	const off = "DD_IAST_TAINT_TRACKING_ENABLED=false"
	mode := childMode(t)
	if mode == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false")
		runChild(t, "off", "DD_IAST_REDACTION_ENABLED=false", off)
		return
	}
	tracking := mode == "on"
	if heapranges.Enabled() != tracking {
		t.Fatalf("taint tracking enabled %t, want %t", heapranges.Enabled(), tracking)
	}
	var failed problems
	router := chiRouter(t, &failed)
	a := startAgent(t, true)
	const chiComponent, httpComponent = "go-chi/chi.v5", "net/http"
	setups := []struct {
		name    string
		handler http.Handler
		// components are the components of the server spans of a request, from the root span.
		components []string
	}{
		{"chi-only", router, []string{chiComponent}},
		{"chi-in-net-http", httptrace.WrapHandler(router, "test", "test"), []string{httpComponent, chiComponent}},
	}
	type sentCase struct {
		name, value, path string
		read              chiRead
		components        []string
	}
	var cases []sentCase
	for _, setup := range setups {
		for _, http2 := range []bool{false, true} {
			tr := serve(t, setup.handler, http2)
			for _, read := range chiReads(&failed) {
				c := sentCase{name: setup.name + "/" + tr.name + "/" + read.name, read: read, components: setup.components}
				c.value = read.name + "-value-" + setup.name + "-" + tr.name
				c.path = "/" + read.name + "/" + c.value
				owners, executed := telemetry.TaintedRequests.Load(), telemetry.ExecutedSource.HttpRequestPathParameter.Load()
				tr.do(t, request{target: c.path, headers: map[string]string{"X-Case": c.name, "X-Want": c.value}})
				if bound, want := telemetry.TaintedRequests.Load()-owners, map[bool]uint64{true: 1, false: 0}[tracking]; bound != want {
					t.Errorf("%s: %d requests got an owner, want %d", c.name, bound, want)
				}
				// Each accessor call counts: the 3 reads of the parameter that does not exist, and the 2 reads of the case.
				want := uint64(3)
				if read.accessor {
					want += 2
				}
				if !tracking {
					want = 0
				}
				if ran := telemetry.ExecutedSource.HttpRequestPathParameter.Load() - executed; ran != want {
					t.Errorf("%s: %d path parameter sources ran, want %d", c.name, ran, want)
				}
				cases = append(cases, c)
			}
		}
	}
	failed.check(t)
	if !tracking {
		for origin, counter := range telemetry.ExecutedSource.Each {
			if count := counter.Load(); count != 0 {
				t.Errorf("%d sources of %v ran", count, origin)
			}
		}
	}

	sent := a.finishedSpans(t)
	for _, c := range cases {
		root := spanOf(t, sent, c.name)
		// The server spans of the request: the root span, then the span below it, if there is one.
		trace := []sentSpan{root}
		for _, span := range sent {
			if span.parent == root.id {
				trace = append(trace, span)
			}
		}
		if root.parent != 0 || len(trace) != len(c.components) {
			t.Errorf("%s: the request has %d spans and the parent %d, want %d spans and no parent", c.name, len(trace), root.parent, len(c.components))
			continue
		}
		for i, span := range trace {
			if component := span.meta["component"]; component != c.components[i] {
				t.Errorf("%s: span %d has the component %q, want %q", c.name, i, component, c.components[i])
			}
			if _, reported := span.event(t); i > 0 && reported {
				t.Errorf("%s: the span below the root span has an event", c.name)
			}
		}
		if !tracking {
			checkNoFinding(t, c.name, root, constants.VulnerabilityTypeSqlInjection)
			if event, _ := root.event(t); len(event.Sources) != 0 {
				t.Errorf("%s: the event has sources: %+v", c.name, event.Sources)
			}
			continue
		}
		want := taintedPart{value: c.value, origin: constants.OriginHttpRequestPath, source: c.path}
		if c.read.accessor {
			want = taintedPart{value: c.value, origin: constants.OriginHttpRequestPathParameter, name: "id", source: c.value}
		}
		checkFinding(t, c.name, root, constants.VulnerabilityTypeSqlInjection, queryPrefix+c.value+querySuffix, want)
	}
}
