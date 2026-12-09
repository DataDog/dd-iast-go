// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package ownertest

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/ext"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
	"github.com/DataDog/dd-trace-go/v2/instrumentation/httptrace"

	_ "github.com/DataDog/dd-iast-go/instrumentation/httptrace"
	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/spans"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	"github.com/DataDog/dd-iast-go/internal/taint/owner/internal/knobs"
	"github.com/DataDog/dd-iast-go/taint"
)

func runChild(t *testing.T) bool {
	t.Helper()
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("taint tracking is not supported on this platform")
	}
	if info, ok := debug.ReadBuildInfo(); ok && unsupportedSanitizer(info) {
		t.Skip("taint tracking is not supported with this sanitizer")
	}
	if os.Getenv("OWNER_TEST_CHILD") != "" {
		if !heapranges.Enabled() {
			t.Fatal("taint tracking did not start")
		}
		return true
	}
	args := []string{"-test.run=^" + t.Name() + "$"}
	coverageDir := os.Getenv("DD_IAST_TEST_GOCOVERDIR")
	if coverageDir == "" {
		if coverage := flag.Lookup("test.gocoverdir"); coverage != nil {
			coverageDir = coverage.Value.String()
		}
	}
	if coverageDir != "" {
		args = append(args, "-test.gocoverdir="+coverageDir)
	}
	cmd := exec.Command(os.Args[0], args...) //nolint:gosec // The test executable and arguments come from the test runner.
	cmd.Env = append(os.Environ(), "OWNER_TEST_CHILD=1", "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child failed: %v\n%s", err, out)
	}
	return false
}

func unsupportedSanitizer(info *debug.BuildInfo) bool {
	for _, setting := range info.Settings {
		if (setting.Key == "-asan" || setting.Key == "-msan") && setting.Value == "true" {
			return true
		}
	}
	return false
}

func TestUnsupportedSanitizer(t *testing.T) {
	for _, tc := range []struct {
		key, value string
		want       bool
	}{
		{"-asan", "true", true},
		{"-msan", "true", true},
		{"-race", "true", false},
		{"-asan", "false", false},
	} {
		info := &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: tc.key, Value: tc.value}}}
		if got := unsupportedSanitizer(info); got != tc.want {
			t.Fatalf("%s=%s: got %t, want %t", tc.key, tc.value, got, tc.want)
		}
	}
}

func TestServerWrappersBindOneOwnerPerRequest(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	r := httptest.NewRequest("GET", "http://example.test/test", nil)
	r.RequestURI = "/test"
	_, rt, after, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), r)
	if rt == nil {
		t.Fatal("request missing")
	}
	if heapranges.GoroutineOwner() == heapranges.NoOwner {
		t.Fatal("request has no owner")
	}
	value := strings.Clone("untrusted-value")
	if !taint.TaintString(rt.Context(), value, taint.OriginHTTPRequestQuery, "q") || !taint.IsTaintedString(rt.Context(), value) {
		t.Fatal("request did not retain its taint")
	}
	body := []byte("untrusted-body")
	if !taint.TaintBytes(rt.Context(), body, taint.OriginHTTPRequestBody, "") || !taint.IsTaintedBytes(rt.Context(), body) {
		t.Fatal("request did not retain its byte taint")
	}
	body[0] = 'X'
	if taint.IsTaintedBytes(rt.Context(), body) {
		t.Fatal("modified byte taint survived")
	}
	after()
	if taint.IsTaintedString(rt.Context(), value) {
		t.Fatal("closed request retained its taint")
	}
	if heapranges.GoroutineOwner() != heapranges.NoOwner {
		t.Fatal("owner remained after finish")
	}
}

func TestMissingServerWrapperTurnsTaintOff(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	client := tracer.StartSpan("client", tracer.Tag(ext.SpanType, ext.SpanTypeWeb), tracer.Tag(ext.SpanKind, ext.SpanKindClient), tracer.Tag(ext.Component, "net/http"))
	client.Finish()
	other := tracer.StartSpan("other", tracer.Tag(ext.SpanType, ext.SpanTypeWeb), tracer.Tag(ext.Component, "other"))
	other.Finish()
	if !heapranges.Enabled() {
		t.Fatal("client or unrelated span tripped tracking")
	}
	span := tracer.StartSpan("server", tracer.Tag(ext.SpanType, "custom"), tracer.Tag(ext.SpanKind, ext.SpanKindServer), tracer.Tag(ext.Component, "net/http"))
	span.Finish()
	if heapranges.Enabled() {
		t.Fatal("missing wrapper did not trip taint tracking")
	}
}

func TestStartRequestSpanBindsOwner(t *testing.T) {
	if !runChild(t) {
		return
	}
	value := strings.Clone("request-value")
	p := unsafe.Pointer(unsafe.StringData(value)) //nolint:gosec // value stays live through the calls.
	if len(owner.Attribute(context.Background(), p, uintptr(len(value)), nil)) != 0 || owner.IsTainted(context.Background(), p, uintptr(len(value))) {
		t.Fatal("unowned value has taint")
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	r := httptest.NewRequest("GET", "http://example.test/path", nil)
	span, ctx, finish := httptrace.StartRequestSpan(r)
	if span == nil || heapranges.GoroutineOwner() == heapranges.NoOwner {
		t.Fatal("request has no span or owner")
	}
	if !taint.TaintString(ctx, value, taint.OriginHTTPRequestPath, "path") || !taint.IsTaintedString(ctx, value) {
		t.Fatal("request did not retain its taint")
	}
	if taint.TaintString(ctx, value, taint.Origin("unknown"), "") || taint.TaintBytes(ctx, []byte(value), taint.Origin("unknown"), "") {
		t.Fatal("unknown origin was accepted")
	}
	finish(200, nil)
	if taint.IsTaintedString(ctx, value) {
		t.Fatal("finished request retained its taint")
	}
}

func TestInvalidSourcesDoNotCountMissingOwner(t *testing.T) {
	if !runChild(t) {
		return
	}
	before := telemetry.TaintDropped[telemetry.OwnerNotFound].Load()
	for _, value := range []string{"", "x", strings.Repeat("x", 64*1024+1)} {
		if taint.TaintString(context.Background(), value, taint.OriginHTTPRequestPath, "") {
			t.Fatal("invalid source was accepted")
		}
	}
	if telemetry.TaintDropped[telemetry.OwnerNotFound].Load() != before {
		t.Fatal("invalid source counted as missing owner")
	}
}

func TestStartRequestSpanAllocationsWithTaintEnabled(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	r := httptest.NewRequest("GET", "http://example.test/path", nil)
	allocations := testing.AllocsPerRun(100, func() {
		_, ctx, finish := httptrace.StartRequestSpan(r, tracer.ResourceName("request"))
		if heapranges.GoroutineOwner() == heapranges.NoOwner || ctx == nil {
			t.Fatal("wrapper did not bind an owner")
		}
		finish(200, nil)
	})
	if allocations <= 0 {
		t.Fatalf("unexpected allocation count: %v", allocations)
	}
	t.Logf("StartRequestSpan with taint: %.1f allocations per call", allocations)
}

func TestStartRequestSpanAllocations(t *testing.T) {
	mock := mocktracer.Start()
	defer mock.Stop()
	r := httptest.NewRequest("GET", "http://example.test/path", nil)
	allocations := testing.AllocsPerRun(100, func() {
		_, _, finish := httptrace.StartRequestSpan(r, tracer.ResourceName("request"))
		finish(200, nil)
	})
	t.Logf("StartRequestSpan: %.1f allocations per call", allocations)
}

func TestServerWrappersMatchUnwovenBehavior(t *testing.T) {
	testServerWrappersMatchUnwovenBehavior(t, false)
}

func TestServerWrappersMatchUnwovenBehaviorWithTaintEnabled(t *testing.T) {
	if !runChild(t) {
		return
	}
	testServerWrappersMatchUnwovenBehavior(t, true)
}

func testServerWrappersMatchUnwovenBehavior(t *testing.T, enabled bool) {
	t.Helper()
	mock := mocktracer.Start()
	defer mock.Stop()
	r := httptest.NewRequest("GET", "http://example.test/path", nil)
	_, returned, finish, handled := httptrace.BeforeHandle(nil, httptest.NewRecorder(), r)
	if returned == nil || returned.URL.String() != r.URL.String() || handled || finish == nil {
		t.Fatal("wrapper changed return values")
	}
	if enabled && heapranges.GoroutineOwner() == heapranges.NoOwner {
		t.Fatal("wrapper did not bind an owner")
	}
	finish()
	defer func() {
		if recover() == nil {
			t.Fatal("wrapper swallowed panic")
		}
	}()
	httptrace.BeforeHandle(nil, httptest.NewRecorder(), nil)
}

func TestServerWrappersReuseOnlySameRequest(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	first := httptest.NewRequest("GET", "http://example.test/same", nil)
	_, first, finishFirst, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), first)
	defer finishFirst()
	second, err := http.NewRequestWithContext(first.Context(), "GET", "http://example.test/same", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, same := range []*http.Request{first.WithContext(first.Context()), first.Clone(first.Context())} {
		_, nested, finishNested, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), same)
		if heapranges.GoroutineOwner() == heapranges.NoOwner {
			t.Fatal("same request has no owner")
		}
		value := strings.Clone("same-owner-value")
		if !taint.TaintString(first.Context(), value, taint.OriginHTTPRequestQuery, "first") || !taint.IsTaintedString(nested.Context(), value) {
			t.Fatal("same request did not reuse its owner")
		}
		finishNested()
	}
	http.StripPrefix("/same", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, nested, finish, _ := httptrace.BeforeHandle(nil, w, r)
		defer finish()
		value := strings.Clone("stripped-owner")
		if !taint.TaintString(first.Context(), value, taint.OriginHTTPRequestQuery, "first") || !taint.IsTaintedString(nested.Context(), value) {
			t.Error("stripped request did not reuse its owner")
		}
	})).ServeHTTP(httptest.NewRecorder(), first)
	_, second, finishSecond, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), second)
	defer finishSecond()
	value := strings.Clone("first-owner-value")
	if !taint.TaintString(first.Context(), value, taint.OriginHTTPRequestQuery, "first") {
		t.Fatal("first request has no owner")
	}
	if taint.IsTaintedString(second.Context(), value) {
		t.Fatal("new request shares the first request owner")
	}
}

func TestTripDuringRequestsClosesOwners(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	_, a, finishA, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/a", nil))
	owned := uint64(heapranges.GoroutineOwner())
	pinned, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	knobs.AfterPin = func() { close(pinned); <-release }
	go func() {
		defer close(done)
		taint.TaintString(a.Context(), strings.Clone("request-a"), taint.OriginHTTPRequestQuery, "a")
	}()
	<-pinned
	_, _, finishB, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/b", nil))
	knobs.HiddenWrapper = func() uint32 { return 1 }
	finishB()
	knobs.HiddenWrapper = nil
	if heapranges.Enabled() {
		t.Fatal("missing wrapper did not trip tracking")
	}
	finishA()
	close(release)
	<-done
	knobs.AfterPin = nil
	if heapranges.OwnerLive(uint32(owned>>40), owned&(1<<40-1)) {
		t.Fatal("tripped owner remained live")
	}
	reads := 0
	knobs.SlotRead = func() { reads++ }
	for range 100 {
		tracer.StartSpan("later").Finish()
	}
	knobs.SlotRead = nil
	if reads != 0 {
		t.Fatalf("read %d slots after cleanup", reads)
	}
}

func BenchmarkSpanFinishWithWrapperCheck(b *testing.B) {
	if !build.Instrumented() || !heapranges.Enabled() {
		b.Skip("instrumented taint tracking required")
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	owner.EnterServerWrapper(9)
	owner.EnterServerWrapper(10)
	root := tracer.StartSpan("root")
	defer root.Finish()
	for _, missing := range []bool{false, true} {
		b.Run(map[bool]string{false: "installed", true: "missing"}[missing], func(b *testing.B) {
			if missing {
				knobs.HiddenWrapper = func() uint32 { return 2 }
			}
			defer func() { knobs.HiddenWrapper = nil }()
			span := root.StartChild("child")
			b.ResetTimer()
			for range b.N {
				span.Finish()
			}
		})
	}
}

func TestServerSpanFinishDuringOwnerStart(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	knobs.SpanStartStep = func(span *tracer.Span, step int) {
		if step == 5 {
			done := make(chan struct{})
			go func() { span.Finish(); close(done) }()
			<-done
		}
	}
	_, r, finish, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/a", nil))
	knobs.SpanStartStep = nil
	defer finish()
	value := strings.Clone("finished-request")
	if taint.TaintString(r.Context(), value, taint.OriginHTTPRequestQuery, "value") || heapranges.GoroutineOwner() != heapranges.NoOwner {
		t.Fatal("finished span left an owner")
	}
	if heapranges.OwnerLive(0, 1) {
		t.Fatal("finished span left a live slot")
	}
}

func TestStaleOwnerHandleIsRefused(t *testing.T) {
	if !runChild(t) {
		return
	}
	config.MaxConcurrentRequests = 1
	mock := mocktracer.Start()
	defer mock.Stop()
	first := httptest.NewRequest("GET", "http://example.test/a", nil)
	_, a, finishA, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), first)
	pinned, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	knobs.AfterPin = func() { close(pinned); <-release }
	value := strings.Clone("old-request")
	go func() { defer close(done); taint.TaintString(a.Context(), value, taint.OriginHTTPRequestQuery, "old") }()
	<-pinned
	finishA()
	_, blocked, finishBlocked, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/b", nil))
	if heapranges.GoroutineOwner() != heapranges.NoOwner {
		t.Fatal("request acquired a pinned slot")
	}
	if taint.IsTaintedString(blocked.Context(), value) {
		t.Fatal("request acquired a pinned slot")
	}
	finishBlocked()
	close(release)
	<-done
	knobs.AfterPin = nil
	_, next, finishNext, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/c", nil))
	defer finishNext()
	fresh := strings.Clone("fresh-request")
	if !taint.TaintString(next.Context(), fresh, taint.OriginHTTPRequestQuery, "fresh") {
		t.Fatal("slot was not reused")
	}
	if taint.TaintString(a.Context(), value, taint.OriginHTTPRequestQuery, "stale") {
		t.Fatal("stale owner accepted")
	}
	finishA()
	if !taint.IsTaintedString(next.Context(), fresh) {
		t.Fatal("stale finish closed the next owner")
	}
}

func TestSampledOutRequestsUseNoSlot(t *testing.T) {
	if !runChild(t) {
		return
	}
	config.MaxConcurrentRequests, config.RequestSamplingPct = 2, 50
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
	type result struct{ owner, tainted, annotation bool }
	release := make(chan struct{})
	var done []chan struct{}
	for _, id := range append(omitted, sampled...) {
		resultCh, finished := make(chan result, 1), make(chan struct{})
		done = append(done, finished)
		go func() {
			defer close(finished)
			cfg := &httptrace.ServeConfig{SpanOpts: []tracer.StartSpanOption{tracer.WithSpanID(id)}}
			_, r, finish, _ := httptrace.BeforeHandle(cfg, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/path", nil))
			span, _ := tracer.SpanFromContext(r.Context())
			value := strings.Clone("request-value")
			resultCh <- result{heapranges.GoroutineOwner() != heapranges.NoOwner, taint.TaintString(r.Context(), value, taint.OriginHTTPRequestQuery, "value"), spans.AnnotationFor(span).Sampled}
			<-release
			finish()
		}()
		got := <-resultCh
		want := id == sampled[0] || id == sampled[1]
		if got.owner != want || got.tainted != want || got.annotation != want {
			t.Fatalf("span %d: sampled %v, got %+v", id, want, got)
		}
	}
	close(release)
	for _, finished := range done {
		<-finished
	}
}

func TestRequestSlotIndexHasNoDataRace(t *testing.T) {
	if !runChild(t) {
		return
	}
	config.MaxConcurrentRequests = 2
	mock := mocktracer.Start()
	defer mock.Stop()
	for i := 0; i < 10000; i++ {
		// The 1-byte request target gets no label at owner start, so only the stale handle reaches the pause.
		_, old, finishOld, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
		paused, resume, done := make(chan struct{}), make(chan struct{}), make(chan bool, 1)
		knobs.BeforePin = func() { close(paused); <-resume }
		go func() {
			done <- taint.TaintString(old.Context(), strings.Clone("stale-value"), taint.OriginHTTPRequestQuery, "old")
		}()
		<-paused
		finishOld()
		_, next, finishNext, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
		close(resume)
		if <-done {
			t.Fatal("stale handle reached a new request")
		}
		knobs.BeforePin = nil
		if next == nil || heapranges.GoroutineOwner() == heapranges.NoOwner {
			t.Fatalf("new owner was not live at iteration %d", i)
		}
		finishNext()
	}
}

func TestConcurrentRequestSlotReuse(t *testing.T) {
	if !runChild(t) {
		return
	}
	config.MaxConcurrentRequests = 2
	mock := mocktracer.Start()
	defer mock.Stop()
	for range 10000 {
		_, old, finishOld, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/old", nil))
		value := strings.Clone("concurrent-value")
		start, done := make(chan struct{}), make(chan struct{})
		go func() {
			<-start
			taint.TaintString(old.Context(), value, taint.OriginHTTPRequestQuery, "old")
			close(done)
		}()
		close(start)
		finishOld()
		_, next, finishNext, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/new", nil))
		<-done
		if taint.IsTaintedString(next.Context(), value) {
			t.Fatal("a concurrent lookup reached the next owner")
		}
		finishNext()
	}
}

func TestPooledSpanReuseKeepsTheNextOwner(t *testing.T) {
	if !runChild(t) {
		return
	}
	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer agent.Close()
	if err := tracer.Start(tracer.WithAgentURL(agent.URL), tracer.WithSpanPool(true)); err != nil {
		t.Fatal(err)
	}
	defer tracer.Stop()
	for i := 0; i < 100; i++ {
		_, first, finishFirst, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/a", nil))
		firstSpan, _ := tracer.SpanFromContext(first.Context())
		finishFirst()
		for j := 0; j < 5; j++ {
			runtime.Gosched()
			tracer.Flush()
		}
		_, second, finishSecond, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/b", nil))
		secondSpan, _ := tracer.SpanFromContext(second.Context())
		if firstSpan == secondSpan {
			value := strings.Clone("pooled-owner")
			if !taint.TaintString(second.Context(), value, taint.OriginHTTPRequestQuery, "new") || !taint.IsTaintedString(second.Context(), value) {
				t.Fatal("reused span has no live owner")
			}
			finishSecond()
			if taint.IsTaintedString(second.Context(), value) {
				t.Fatal("owner survived its finish")
			}
			return
		}
		finishSecond()
	}
	t.Fatal("span pool did not reuse a span")
}

func TestTaintAPIUsesTheCurrentOwner(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	_, first, finishFirst, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/a", nil))
	_, second, finishSecond, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/b", nil))
	value := strings.Clone("first-value")
	if !taint.TaintString(first.Context(), value, taint.OriginHTTPRequestQuery, "first") || !taint.IsTaintedString(first.Context(), value) || taint.IsTaintedString(second.Context(), value) {
		t.Fatal("string taint was not isolated")
	}
	if taint.TaintString(first.Context(), "constant-value", taint.OriginHTTPRequestQuery, "constant") {
		t.Fatal("constant was tainted")
	}
	finishFirst()
	if taint.IsTaintedString(first.Context(), value) || taint.TaintString(first.Context(), value, taint.OriginHTTPRequestQuery, "stale") {
		t.Fatal("finished owner accepted taint")
	}
	finishSecond()
	before := telemetry.TaintDropped[telemetry.OwnerNotFound].Load()
	if taint.TaintString(context.Background(), strings.Clone("no-owner"), taint.OriginHTTPRequestQuery, "none") {
		t.Fatal("taint succeeded without an owner")
	}
	if telemetry.TaintDropped[telemetry.OwnerNotFound].Load() != before+1 {
		t.Fatal("missing owner was not counted")
	}
}

func TestTaintAPIWithoutSnapshotArea(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	knobs.NoSnapshot = func() bool { return true }
	_, r, finish, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/a", nil))
	knobs.NoSnapshot = nil
	defer finish()
	if taint.TaintBytes(r.Context(), []byte("mutable-data"), taint.OriginHTTPRequestBody, "") {
		t.Fatal("mutable taint succeeded without a snapshot")
	}
	value := strings.Clone("immutable-data")
	if !taint.TaintString(r.Context(), value, taint.OriginHTTPRequestQuery, "") || !taint.IsTaintedString(r.Context(), value) {
		t.Fatal("immutable taint failed without a snapshot")
	}
}

func TestRegistryBounds(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	// The 1-byte request targets get no label at owner start, so every record is for a value of this test.
	_, r, finish, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	defer finish()
	values := make([]string, 257)
	for i := range values {
		values[i] = strings.Clone(fmt.Sprintf("registry-value-%04d", i))
		if !taint.TaintString(r.Context(), values[i], taint.OriginHTTPRequestQuery, "value") {
			t.Fatalf("label %d failed", i)
		}
	}
	if !taint.IsTaintedString(r.Context(), values[255]) {
		t.Fatal("last record missing")
	}
	if taint.IsTaintedString(r.Context(), values[256]) {
		t.Fatal("overflow label got a source")
	}
	config.TruncationMaxValue = 250
	_, arenaRequest, finishArena, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	defer finishArena()
	arenaValues := make([]string, 130)
	name := strings.Repeat("n", 256)
	for i := range arenaValues {
		arenaValues[i] = fmt.Sprintf("%03d%s", i, strings.Repeat("v", 247))
		if !taint.TaintString(arenaRequest.Context(), arenaValues[i], taint.OriginHTTPRequestQuery, name) {
			t.Fatalf("arena label %d failed", i)
		}
	}
	if !taint.IsTaintedString(arenaRequest.Context(), arenaValues[128]) || taint.IsTaintedString(arenaRequest.Context(), arenaValues[129]) {
		t.Fatal("source arena bound was not enforced")
	}
}

func TestPartialLabelKeepsItsSource(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	first := httptest.NewRequest("GET", "http://example.test/a", nil)
	second := httptest.NewRequest("GET", "http://example.test/b", nil)
	_, a, finishA, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), first)
	_, b, finishB, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), second)
	defer finishA()
	defer finishB()
	s := strings.Clone("aaaabbbbcccc")
	if !taint.TaintString(a.Context(), s[:8], taint.OriginHTTPRequestQuery, "first-owner") {
		t.Fatal("first label failed")
	}
	if taint.TaintString(b.Context(), s[4:], taint.OriginHTTPRequestQuery, "partial") {
		t.Fatal("overlap should be partial")
	}
	secondValue := strings.Clone("another-input")
	if !taint.TaintString(b.Context(), secondValue, taint.OriginHTTPRequestQuery, "second") {
		t.Fatal("second label failed")
	}
	if taint.IsTaintedString(b.Context(), s[4:8]) || !taint.IsTaintedString(b.Context(), s[8:]) {
		t.Fatal("partial label did not preserve the owning range")
	}
	segments := owner.Attribute(b.Context(), unsafe.Pointer(unsafe.StringData(s[8:])), 4, nil) //nolint:gosec // The string remains live until after the call.
	if len(segments) != 1 || !segments[0].Known || segments[0].Source.Name != "partial" {
		t.Fatalf("partial label has incorrect source: %+v", segments)
	}
}

func TestOwnerClosesWithItsServerSpan(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	cfg := &httptrace.ServeConfig{SpanOpts: []tracer.StartSpanOption{tracer.WithSpanID(42)}}
	first := httptest.NewRequest("GET", "http://example.test/a", nil)
	second := httptest.NewRequest("GET", "http://example.test/b", nil)
	_, a, finishA, _ := httptrace.BeforeHandle(cfg, httptest.NewRecorder(), first)
	_, b, finishB, _ := httptrace.BeforeHandle(cfg, httptest.NewRecorder(), second)
	valueA, valueB := strings.Clone("first-value"), strings.Clone("second-value")
	if !taint.TaintString(a.Context(), valueA, taint.OriginHTTPRequestQuery, "a") || !taint.TaintString(b.Context(), valueB, taint.OriginHTTPRequestQuery, "b") {
		t.Fatal("requests did not get independent owners")
	}
	finishA()
	if taint.IsTaintedString(a.Context(), valueA) || !taint.IsTaintedString(b.Context(), valueB) {
		t.Fatal("first finish did not preserve the second owner")
	}
	finishB()
	if taint.IsTaintedString(b.Context(), valueB) {
		t.Fatal("second owner remained live")
	}
}
