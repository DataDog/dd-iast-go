// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)

const (
	childModeEnv = "IAST_REQUEST_SOURCES_CHILD"
	// childDeadlineEnv gives a child process more time than the default.
	childDeadlineEnv     = "IAST_REQUEST_SOURCES_CHILD_DEADLINE"
	defaultChildDeadline = 2 * time.Minute
)

// childMode returns the mode of the child process that runs the test, or "" in the parent process.
func childMode(t *testing.T) string {
	t.Helper()
	if !build.Instrumented() {
		t.Skip("this binary was not built with otelc or Orchestrion")
	}
	info, _ := debug.ReadBuildInfo()
	if info == nil || !supportsHeapTracking(runtime.GOOS, runtime.GOARCH, info.Settings) {
		t.Skip("taint tracking is not supported in this build")
	}
	mode := os.Getenv(childModeEnv)
	if mode != "" {
		// The child stops itself: a test that does not end must not use the machine after its parent is gone.
		deadline := defaultChildDeadline
		if given, err := time.ParseDuration(os.Getenv(childDeadlineEnv)); err == nil {
			deadline = given
		}
		watchdog := time.AfterFunc(deadline, func() {
			_ = pprof.Lookup("goroutine").WriteTo(os.Stderr, 2)
			fmt.Fprintf(os.Stderr, "the child process did not end in %v\n", deadline)
			os.Exit(2)
		})
		t.Cleanup(func() { watchdog.Stop() })
	}
	return mode
}

// startChild runs the test again in a child process of the test binary, and returns its output and its
// result. The child has taint tracking on and analyzes every request, unless env changes it: an entry "-NAME"
// removes a variable. A test can hold 3 requests at the same time, which is more than the default limit. The
// child stops itself at its deadline; the parent stops it a short time later if it is still there.
func startChild(t *testing.T, mode string, env ...string) (string, error) {
	t.Helper()
	deadline := defaultChildDeadline
	for _, variable := range env {
		if value, ok := strings.CutPrefix(variable, childDeadlineEnv+"="); ok {
			given, err := time.ParseDuration(value)
			if err != nil {
				t.Fatal(err)
			}
			deadline = given
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), deadline+15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v") //nolint:gosec // The test runs its own binary.
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = append(os.Environ(), childModeEnv+"="+mode,
		"DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100", "DD_IAST_MAX_CONCURRENT_REQUESTS=4",
		"DD_TRACE_STARTUP_LOGS=false", "DD_INSTRUMENTATION_TELEMETRY_ENABLED=false", "DD_REMOTE_CONFIGURATION_ENABLED=false")
	for _, variable := range env {
		// "-NAME" removes the variable, also when the parent process has it.
		if name, remove := strings.CutPrefix(variable, "-"); remove {
			cmd.Env = slices.DeleteFunc(cmd.Env, func(entry string) bool { return strings.HasPrefix(entry, name+"=") })
			continue
		}
		cmd.Env = append(cmd.Env, variable)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// runChild runs the test in a child process as startChild does, and fails the test unless the child passes.
func runChild(t *testing.T, mode string, env ...string) string {
	t.Helper()
	out, err := startChild(t, mode, env...)
	// A skipped child test also exits with no error.
	if err != nil || !strings.Contains(out, "--- PASS: "+t.Name()+" ") {
		t.Fatalf("child %q did not pass: %v\n%s", mode, err, out)
	}
	return out
}

func raceDetector() bool {
	info, _ := debug.ReadBuildInfo()
	if info == nil {
		return false
	}
	for _, setting := range info.Settings {
		if setting.Key == "-race" && setting.Value == "true" {
			return true
		}
	}
	return false
}

// problems collects the failures of handlers, which run outside the goroutine of the test.
type problems struct {
	mu sync.Mutex
	// +checklocks:mu
	list []string
}

func (p *problems) add(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.list = append(p.list, fmt.Sprintf(format, args...))
}

func (p *problems) check(t *testing.T) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, problem := range p.list {
		t.Error(problem)
	}
}

// transport is a server that the dd-trace-go net/http integration traces, with its client.
type transport struct {
	name   string
	http2  bool
	server *httptest.Server
	client *http.Client
}

// serve starts a server for a handler that is already traced, over HTTP/1, or over HTTP/2 with TLS.
func serve(t *testing.T, traced http.Handler, http2 bool) transport {
	t.Helper()
	server := httptest.NewUnstartedServer(traced)
	name := "http1"
	if http2 {
		name = "http2"
		server.EnableHTTP2 = true
		server.StartTLS()
	} else {
		server.Start()
	}
	t.Cleanup(server.Close)
	t.Cleanup(func() {
		if failed := taintMemoryWaitsFailed.Swap(0); failed != 0 {
			t.Logf("%d requests started with no free taint memory after a wait of 5 seconds: they can have no label", failed)
		}
	})
	return transport{name: name, http2: http2, server: server, client: server.Client()}
}

// transports serves the handler over HTTP/1, and over HTTP/2 with TLS, with the dd-trace-go net/http integration.
func transports(t *testing.T, handler http.Handler) []transport {
	t.Helper()
	traced := httptrace.WrapHandler(handler, "test", "test")
	return []transport{serve(t, traced, false), serve(t, traced, true)}
}

type request struct {
	method, target, contentType string
	body                        io.Reader
	headers                     map[string]string
}

// waitForTaintMemory waits until the runtime has free taint memory for one more request. Each analyzed request
// takes 64 KiB for the copies of its writable bytes, and the runtime gets this memory back some time after
// the request ends. A test sends its requests faster than that: without the wait, some requests of a long
// test get no label, and the test result depends on the speed of the machine.
func waitForTaintMemory() {
	if !heapranges.Enabled() || noFreeTaintMemory.Load() {
		return
	}
	if !testcontrol.WaitForFreeMemory(256<<10, 5*time.Second) {
		taintMemoryWaitsFailed.Add(1)
	}
}

// taintMemoryWaitsFailed counts the waits that ended with no free taint memory. A request runs in goroutines
// that have no test to log to, so the test that started the server reports the count when it ends.
var taintMemoryWaitsFailed atomic.Int64

// noFreeTaintMemory is true while a test keeps the runtime with no free taint memory on purpose: a request
// must not wait for memory then.
var noFreeTaintMemory atomic.Bool

func (tr transport) send(r request) (string, error) {
	body, _, err := tr.exchange(r)
	return body, err
}

// exchange is send for a test that also needs the headers of the response.
func (tr transport) exchange(r request) (string, http.Header, error) {
	waitForTaintMemory()
	method := r.method
	if method == "" {
		method = http.MethodGet
	}
	sent, err := http.NewRequest(method, tr.server.URL+r.target, r.body)
	if err != nil {
		return "", nil, err
	}
	if r.contentType != "" {
		sent.Header.Set("Content-Type", r.contentType)
	}
	for key, value := range r.headers {
		sent.Header.Set(key, value)
	}
	response, err := tr.client.Do(sent)
	if err != nil {
		return "", nil, fmt.Errorf("%s %s: %w", tr.name, r.target, err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		return "", nil, fmt.Errorf("%s %s: %w", tr.name, r.target, err)
	}
	if want := map[bool]string{false: "HTTP/1.1", true: "HTTP/2.0"}[tr.http2]; response.Proto != want {
		return "", nil, fmt.Errorf("%s %s: the response used %s, want %s", tr.name, r.target, response.Proto, want)
	}
	if response.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("%s %s: status %d: %s", tr.name, r.target, response.StatusCode, body)
	}
	return string(body), response.Header, nil
}

func (tr transport) do(t *testing.T, r request) string {
	t.Helper()
	body, err := tr.send(r)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// tagCase names the span of the request, so that the test finds it in the payload of the agent.
func tagCase(r *http.Request, name string) {
	if span, ok := tracer.SpanFromContext(r.Context()); ok {
		span.Root().SetTag(caseTag, name)
	}
}

type recordingDriver struct {
	mu sync.Mutex
	// +checklocks:mu
	queries []string
}

type recordingConn struct{ driver *recordingDriver }

func (d *recordingDriver) Open(string) (driver.Conn, error) { return recordingConn{d}, nil }

func (d *recordingDriver) record(query string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.queries = append(d.queries, query)
}

func (d *recordingDriver) received(query string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, got := range d.queries {
		if got == query {
			return true
		}
	}
	return false
}

func (c recordingConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c recordingConn) Close() error                        { return nil }
func (c recordingConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }
func (c recordingConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.driver.record(query)
	return sinkRows{}, nil
}

var (
	sourcesDriver   = &recordingDriver{}
	registerSources sync.Once
)

func sourcesDB(t *testing.T) *sql.DB {
	t.Helper()
	registerSources.Do(func() { sql.Register("iast-test-sources", sourcesDriver) })
	db, err := sql.Open("iast-test-sources", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

const (
	queryPrefix = "SELECT * FROM t WHERE c = '"
	querySuffix = "'"
)

func runQuery(ctx context.Context, db *sql.DB, value string) {
	rows, err := db.QueryContext(ctx, queryPrefix+value+querySuffix) //nolint:gosec // Deliberately exercise SQL injection detection.
	if err == nil {
		_ = rows.Close()
	}
}

// taintedPart is a tainted part of the evidence of a finding, with the source that the report gives to it.
type taintedPart struct {
	value  string
	origin constants.Origin
	name   string
	source string
}

func findingsOf(event model.Event, kind constants.VulnerabilityType) []model.Vulnerability {
	var found []model.Vulnerability
	for _, vulnerability := range event.Vulnerabilities {
		if vulnerability.Type == kind {
			found = append(found, vulnerability)
		}
	}
	return found
}

// evidenceOf returns the text of the evidence and its tainted parts. A tainted part that names no source of the
// event has the origin 0.
func evidenceOf(event model.Event, vulnerability model.Vulnerability) (string, []taintedPart) {
	var text strings.Builder
	var parts []taintedPart
	if vulnerability.Evidence == nil {
		return "", nil
	}
	for _, part := range vulnerability.Evidence.ValueParts {
		text.WriteString(part.Value)
		if part.SourceIndex == nil {
			continue
		}
		tainted := taintedPart{value: part.Value}
		if index := *part.SourceIndex; index >= 0 && index < len(event.Sources) {
			source := event.Sources[index]
			tainted.origin, tainted.name, tainted.source = source.Origin, source.Name, source.Value
		}
		parts = append(parts, tainted)
	}
	return text.String(), parts
}

// checkFinding checks that the span has exactly one finding of the type, with exactly the tainted parts, in
// the evidence text.
func checkFinding(t *testing.T, name string, span sentSpan, kind constants.VulnerabilityType, text string, want ...taintedPart) {
	t.Helper()
	event, _ := span.event(t)
	findings := findingsOf(event, kind)
	if len(findings) != 1 {
		t.Errorf("%s: %d findings of %v, want 1: %+v", name, len(findings), kind, event)
		return
	}
	gotText, got := evidenceOf(event, findings[0])
	if gotText != text {
		t.Errorf("%s: evidence %q, want %q", name, gotText, text)
	}
	if len(got) != len(want) {
		t.Errorf("%s: tainted parts %+v, want %+v", name, got, want)
		return
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s: tainted part %d is %+v, want %+v", name, i, got[i], want[i])
		}
	}
}

func checkNoFinding(t *testing.T, name string, span sentSpan, kind constants.VulnerabilityType) {
	t.Helper()
	event, _ := span.event(t)
	if findings := findingsOf(event, kind); len(findings) != 0 {
		t.Errorf("%s: %d findings of %v, want 0: %+v", name, len(findings), kind, event)
	}
}

func rangesOfString(value string) []heapranges.Range {
	if value == "" {
		return nil
	}
	ranges := heapranges.Ranges(unsafe.Pointer(unsafe.StringData(value)), uintptr(len(value)), nil) //nolint:gosec // The string stays live through the call.
	runtime.KeepAlive(value)
	return ranges
}

// director is a handler that keeps each request open, and runs in its goroutine the steps that the test sends.
// A test uses it to order the actions of requests that are open at the same time.
type director struct {
	requests sync.Map
}

type heldRequest struct {
	t       *testing.T
	name    string
	arrived chan struct{}
	steps   chan func(*http.Request)
	stepped chan struct{}
	done    chan error
}

const directorPatience = 30 * time.Second

func (d *director) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := r.Header.Get("X-Case")
	tagCase(r, name)
	value, _ := d.requests.Load(name)
	held, _ := value.(*heldRequest)
	if held == nil {
		http.Error(w, "unknown case "+name, http.StatusInternalServerError)
		return
	}
	held.arrived <- struct{}{}
	for {
		select {
		case step, open := <-held.steps:
			if !open {
				return
			}
			step(r)
			held.stepped <- struct{}{}
		case <-r.Context().Done():
			return
		case <-time.After(2 * directorPatience):
			// The test stopped: the handler must not keep the server open.
			return
		}
	}
}

func (d *director) hold(t *testing.T, tr transport, name string, r request) *heldRequest {
	t.Helper()
	held := &heldRequest{t: t, name: name, arrived: make(chan struct{}, 1), steps: make(chan func(*http.Request)), stepped: make(chan struct{}, 1), done: make(chan error, 1)}
	d.requests.Store(name, held)
	headers := map[string]string{"X-Case": name}
	for key, value := range r.headers {
		headers[key] = value
	}
	r.headers = headers
	go func() {
		_, err := tr.send(r)
		held.done <- err
	}()
	select {
	case <-held.arrived:
	case err := <-held.done:
		t.Fatalf("%s: the request ended before its handler ran: %v", name, err)
	case <-time.After(directorPatience):
		t.Fatalf("%s: the handler did not run", name)
	}
	return held
}

func (h *heldRequest) run(step func(r *http.Request)) {
	h.t.Helper()
	select {
	case h.steps <- step:
	case <-time.After(directorPatience):
		h.t.Fatalf("%s: the handler does not take a step", h.name)
	}
	select {
	case <-h.stepped:
	case <-time.After(directorPatience):
		h.t.Fatalf("%s: a step did not end", h.name)
	}
}

func (h *heldRequest) release() {
	h.t.Helper()
	close(h.steps)
	select {
	case err := <-h.done:
		if err != nil {
			h.t.Fatal(err)
		}
	case <-time.After(directorPatience):
		h.t.Fatalf("%s: the request did not end", h.name)
	}
}

func (d *director) serve(t *testing.T, tr transport, name string, r request, step func(r *http.Request)) {
	t.Helper()
	held := d.hold(t, tr, name, r)
	held.run(step)
	held.release()
}
