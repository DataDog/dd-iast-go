// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package ownertest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/instrumentation/httptrace"

	_ "github.com/DataDog/dd-iast-go/iast/injection/sql" // The SQL sink hooks call into this package.
	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/heartbeat"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
	"github.com/DataDog/dd-iast-go/internal/taint/owner/internal/knobs"
	"github.com/DataDog/dd-iast-go/taint"
)

type countersConnector struct{}
type countersConn struct{}

func (countersConnector) Connect(context.Context) (driver.Conn, error) { return countersConn{}, nil }
func (countersConnector) Driver() driver.Driver                        { return nil }
func (countersConn) Prepare(string) (driver.Stmt, error)               { return nil, driver.ErrSkip }
func (countersConn) Close() error                                      { return nil }
func (countersConn) Begin() (driver.Tx, error)                         { return nil, driver.ErrSkip }
func (countersConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}

type metric struct {
	name  string
	tag   string
	value float64
}

// heartbeatMetrics runs one telemetry heartbeat and returns the counts that it submits.
func heartbeatMetrics() []metric {
	var got []metric
	heartbeat.Report(heartbeat.Metrics{
		Count: func(name string, tags []string, value float64) {
			got = append(got, metric{name, strings.Join(tags, ","), value})
		},
		Gauge: func(string, []string, float64) {},
	})
	return got
}

func servedByTracer(handler http.Handler, before func(*http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if before != nil {
			before(r)
		}
		rw, rt, after, handled := httptrace.BeforeHandle(nil, w, r)
		defer after()
		if !handled {
			handler.ServeHTTP(rw, rt)
		}
	})
}

func post(t *testing.T, target, body string, headers map[string]string) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "text/plain")
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status %d", response.StatusCode)
	}
}

func droppedMetrics(got []metric) []metric {
	var dropped []metric
	for _, m := range got {
		if m.name == "taint.dropped" {
			dropped = append(dropped, m)
		}
	}
	return dropped
}

// telemetryScenario runs in a child process: the counters start at zero, so each value is exact.
func telemetryScenario(t *testing.T, scenario string) {
	if !heapranges.Enabled() {
		t.Fatal("taint tracking did not start")
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	held := func(target string) (*http.Request, func()) {
		_, r, finish, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, target, nil))
		return r, finish
	}
	switch scenario {
	case "sources":
		headerValues := 0
		mux := http.NewServeMux()
		mux.HandleFunc("POST /users/{id}", func(_ http.ResponseWriter, r *http.Request) {
			cookie, err := r.Cookie("sid")
			body, readErr := io.ReadAll(r.Body)
			if r.URL.Query().Get("id") != "query-id" || r.PathValue("id") != "user-42" || err != nil || cookie.Value != "cookie-sid" || readErr != nil || string(body) != "telemetry-body" {
				t.Errorf("unexpected request data: cookie %v, body %q", err, body)
			}
		})
		server := httptest.NewServer(servedByTracer(mux, func(r *http.Request) {
			if r.URL.RawPath != "" {
				t.Errorf("raw path %q", r.URL.RawPath)
			}
			for _, values := range r.Header {
				for _, value := range values {
					if len(value) >= 2 {
						headerValues++
					}
				}
			}
		}))
		defer server.Close()
		post(t, server.URL+"/users/user-42?id=query-id", "telemetry-body", map[string]string{"Cookie": "sid=cookie-sid"})
		if headerValues < 2 || headerValues >= 64 {
			t.Fatalf("%d header values", headerValues)
		}
		want := map[constants.Origin]uint64{
			constants.OriginHttpRequestUri: 1, constants.OriginHttpRequestPath: 1, constants.OriginHttpRequestQuery: 1,
			constants.OriginHttpRequestParameter: 1, constants.OriginHttpRequestPathParameter: 1,
			constants.OriginHttpRequestCookieValue: 1, constants.OriginHttpRequestBody: 1,
			constants.OriginHttpRequestHeader: uint64(headerValues),
		}
		var wantMetrics []metric
		for origin, counter := range telemetry.ExecutedSource.Each {
			if counter.Load() != want[origin] {
				t.Errorf("executed sources of %v = %d, want %d", origin, counter.Load(), want[origin])
			}
			if want[origin] != 0 {
				wantMetrics = append(wantMetrics, metric{"executed.source", "source_type:" + origin.String(), float64(want[origin])})
			}
		}
		got := heartbeatMetrics()
		for _, m := range wantMetrics {
			if !slices.Contains(got, m) {
				t.Errorf("the heartbeat did not submit %+v: %+v", m, got)
			}
		}
	case "budget":
		restore := testcontrol.ExhaustRecords()
		r, finish := held("/")
		labelled := taint.TaintString(r.Context(), strings.Clone("tainted-value"), taint.OriginHTTPRequestQuery, "q")
		finish()
		restore()
		if labelled || telemetry.TaintDropped[telemetry.TaintSetRefused].Load() != 1 || heapranges.DroppedWrites() != 1 {
			t.Fatalf("labelled %t, set_refused %d, dropped writes %d", labelled, telemetry.TaintDropped[telemetry.TaintSetRefused].Load(), heapranges.DroppedWrites())
		}
		got := heartbeatMetrics()
		if !slices.Contains(got, metric{"taint.dropped", "reason:budget", 1}) || !slices.Contains(got, metric{"taint.dropped", "reason:set_refused", 1}) {
			t.Fatalf("heartbeat: %+v", droppedMetrics(got))
		}
		if again := droppedMetrics(heartbeatMetrics()); len(again) != 0 {
			t.Fatalf("the second heartbeat submitted the same drops again: %+v", again)
		}
	case "static":
		// Constants are static memory, which gets no label.
		const target = "/static/path"
		request := &http.Request{Method: http.MethodGet, RequestURI: target, URL: &url.URL{Path: target}, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Host: "example.test", Body: http.NoBody}
		_, _, finish, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), request)
		finish()
		if telemetry.TaintDropped[telemetry.TaintSetRefused].Load() != 2 || heapranges.DroppedWrites() != 0 {
			t.Fatalf("set_refused %d, dropped writes %d", telemetry.TaintDropped[telemetry.TaintSetRefused].Load(), heapranges.DroppedWrites())
		}
		got := heartbeatMetrics()
		if !slices.Contains(got, metric{"taint.dropped", "reason:set_refused", 2}) || slices.ContainsFunc(got, func(m metric) bool { return m.tag == "reason:budget" }) {
			t.Fatalf("heartbeat: %+v", droppedMetrics(got))
		}
	case "table-full":
		_, finishFirst := held("/first")
		_, finishSecond := held("/second")
		finishSecond()
		finishFirst()
		if telemetry.TaintDropped[telemetry.OwnerTableFull].Load() != 1 || !slices.Contains(heartbeatMetrics(), metric{"taint.dropped", "reason:owner_table_full", 1}) {
			t.Fatalf("owner_table_full = %d", telemetry.TaintDropped[telemetry.OwnerTableFull].Load())
		}
	case "no-owner":
		r, finish := held("/?id=tainted-id")
		done := make(chan string)
		go func() {
			values, _ := url.ParseQuery(r.URL.RawQuery)
			clean := url.Values{"id": {strings.Clone("clean-value")}}
			done <- values.Get("id") + clean.Get("id")
		}()
		got := <-done
		finish()
		if got != "tainted-idclean-value" || telemetry.TaintDropped[telemetry.OwnerNotFound].Load() != 1 || !slices.Contains(heartbeatMetrics(), metric{"taint.dropped", "reason:no_owner_found", 1}) {
			t.Fatalf("values %q, no_owner_found = %d", got, telemetry.TaintDropped[telemetry.OwnerNotFound].Load())
		}
	case "sink-tainted", "sink-clean", "sink-unsampled":
		db := sql.OpenDB(countersConnector{})
		defer func() { _ = db.Close() }()
		r, finish := held("/?id=tainted-id")
		query := "SELECT 1"
		if scenario == "sink-tainted" {
			query = "SELECT '" + r.URL.Query().Get("id") + "'"
		}
		if _, err := db.ExecContext(r.Context(), query); err != nil {
			t.Fatal(err)
		}
		finish()
		want := uint64(1)
		if scenario == "sink-unsampled" {
			want = 0
		}
		submitted := slices.Contains(heartbeatMetrics(), metric{"executed.sink", "vulnerability_type:" + constants.VulnerabilityTypeSqlInjection.String(), 1})
		for vulnerability, counter := range telemetry.ExecutedSink.Each {
			if vulnerability == constants.VulnerabilityTypeSqlInjection && (counter.Load() != 0 || submitted != (want == 1)) {
				t.Fatalf("executed SQL sinks after the heartbeat = %d, submitted %t, want %d", counter.Load(), submitted, want)
			}
		}
	case "requests":
		_, finishFirst := held("/first")
		finishFirst()
		_, finishSecond := held("/second")
		finishSecond()
		if telemetry.TaintedRequests.Load() != 2 || !slices.Contains(heartbeatMetrics(), metric{"request.owner.bound", "", 2}) {
			t.Fatalf("requests with an owner = %d", telemetry.TaintedRequests.Load())
		}
	case "trip":
		knobs.BodyLabelStep = func() { panic("forced") }
		var body []byte
		server := httptest.NewServer(servedByTracer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			body, _ = io.ReadAll(r.Body)
		}), nil))
		defer server.Close()
		post(t, server.URL+"/", "telemetry-body", nil)
		if string(body) != "telemetry-body" || telemetry.HeapTaintTrips.Load() != 1 || !slices.Contains(heartbeatMetrics(), metric{"taint.breaker.tripped", "", 1}) {
			t.Fatalf("body %q, breaker trips = %d", body, telemetry.HeapTaintTrips.Load())
		}
	default:
		t.Fatalf("unknown scenario %q", scenario)
	}
}

func TestTelemetryCounters(t *testing.T) {
	if scenario := os.Getenv("TELEMETRY_COUNTERS_SCENARIO"); scenario != "" {
		telemetryScenario(t, scenario)
		return
	}
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("taint tracking is not supported on this platform")
	}
	if info, ok := debug.ReadBuildInfo(); ok && unsupportedSanitizer(info) {
		t.Skip("taint tracking is not supported with this sanitizer")
	}
	for _, scenario := range []struct {
		name string
		env  []string
	}{
		{"sources", nil}, {"budget", nil}, {"static", nil}, {"table-full", []string{"DD_IAST_MAX_CONCURRENT_REQUESTS=1"}},
		{"no-owner", nil}, {"sink-tainted", nil}, {"sink-clean", nil}, {"sink-unsampled", []string{"DD_IAST_REQUEST_SAMPLING=0"}},
		{"requests", nil}, {"trip", nil},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestTelemetryCounters$", "-test.v"}, childCoverage()...)...) //nolint:gosec // The test runs its own binary.
			cmd.Env = append(os.Environ(), "TELEMETRY_COUNTERS_SCENARIO="+scenario.name, "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100")
			cmd.Env = append(cmd.Env, scenario.env...)
			if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestTelemetryCounters") {
				t.Fatalf("child did not pass: %v\n%s", err, out)
			}
		})
	}
}

// childCoverage returns the argument that makes a child process of the test binary write its coverage data
// where the coverage run of CI collects it.
func childCoverage() []string {
	dir := os.Getenv("DD_IAST_TEST_GOCOVERDIR")
	if dir == "" {
		if coverage := flag.Lookup("test.gocoverdir"); coverage != nil {
			dir = coverage.Value.String()
		}
	}
	if dir == "" {
		return nil
	}
	return []string{"-test.gocoverdir=" + dir}
}
