// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/instrumentation/httptrace"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// runChild runs the test again in a child process with taint tracking on. It reports whether the caller is
// that child.
func runChild(t *testing.T) bool {
	t.Helper()
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("taint tracking is not supported on this platform")
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if (setting.Key == "-asan" || setting.Key == "-msan") && setting.Value == "true" {
				t.Skip("taint tracking is not supported with this sanitizer")
			}
		}
	}
	if os.Getenv("PROPAGATION_TEST_CHILD") != "" {
		if !heapranges.Enabled() {
			t.Fatal("taint tracking did not start")
		}
		return true
	}
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^" + t.Name() + "$", "-test.v"}, childCoverage()...)...) //nolint:gosec // The test runs its own binary.
	cmd.Env = append(os.Environ(), "PROPAGATION_TEST_CHILD=1", "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100", "DD_IAST_MAX_CONCURRENT_REQUESTS=4")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("child did not pass: %v\n%s", err, out)
	}
	childOutput = string(out)
	return false
}

// childOutput is the output of the last child process that passed.
var childOutput string

// sampledRequest starts a request with an owner on the current goroutine, and returns the label of its body.
func sampledRequest(t *testing.T) (context.Context, heapranges.Origin, func()) {
	t.Helper()
	_, r, finish, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil))
	if heapranges.GoroutineOwner() == heapranges.NoOwner {
		t.Fatal("the request has no owner")
	}
	// The label of a small value with the body origin is the label that the reads of this request set.
	seed := []byte("body")
	p := unsafe.Pointer(&seed[0]) //nolint:gosec // The value stays live through the calls.
	if !owner.AddSource(r.Context(), p, uintptr(len(seed)), heapranges.Immutable, constants.OriginHttpRequestBody, "", "body") {
		t.Fatal("cannot make the body source")
	}
	ranges := heapranges.Ranges(p, uintptr(len(seed)), nil)
	if len(ranges) != 1 {
		t.Fatalf("body seed ranges: %+v", ranges)
	}
	return r.Context(), ranges[0].Origin, finish
}

// read is one Read of a scripted reader.
type read struct {
	// size is the largest number of bytes to return. 0 returns (0, nil), and a negative size fills p.
	size int
	// clean bytes get no label.
	clean bool
	// result replaces the byte count, for a reader that breaks its contract.
	result func(p []byte) int
	// before runs first, for a reader that reads another reader or panics.
	before func()
}

// scripted is a reader that labels the bytes of each read as the body read hook does.
type scripted struct {
	data  []byte
	label heapranges.Origin
	reads []read
	// repeat is the read to use when reads is empty.
	repeat read
	off    int
	sizes  []int
}

func (s *scripted) Read(p []byte) (int, error) {
	step := s.repeat
	if len(s.reads) != 0 {
		step, s.reads = s.reads[0], s.reads[1:]
	}
	if step.before != nil {
		step.before()
	}
	if step.result != nil {
		return step.result(p), nil
	}
	if step.size == 0 {
		s.sizes = append(s.sizes, 0)
		return 0, nil
	}
	if s.off == len(s.data) {
		return 0, io.EOF
	}
	n := min(len(p), len(s.data)-s.off)
	if step.size > 0 {
		n = min(n, step.size)
	}
	copy(p, s.data[s.off:s.off+n])
	start := unsafe.Pointer(unsafe.SliceData(p)) //nolint:gosec // The buffer stays live through the calls.
	heapranges.Clear(start, uintptr(n))
	if !step.clean {
		heapranges.SetLabel(start, uintptr(n), s.label, heapranges.Exposed)
	}
	s.off += n
	s.sizes = append(s.sizes, n)
	return n, nil
}

func payload(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i*7 + i>>8)
	}
	return data
}

func rangesOf(b []byte) []heapranges.Range {
	if len(b) == 0 {
		return nil
	}
	return heapranges.Ranges(unsafe.Pointer(&b[0]), uintptr(len(b)), nil) //nolint:gosec // The slice stays live through the call.
}

type outcome struct {
	result   []byte
	err      error
	panicked string
}

func readAll(r io.Reader) (o outcome) {
	defer func() {
		if value := recover(); value != nil {
			o.panicked = fmt.Sprint(value)
		}
	}()
	o.result, o.err = io.ReadAll(r)
	return o
}

// original runs io.ReadAll in a goroutine with no owner: the hook does not wrap such a call.
func original(r io.Reader) outcome {
	done := make(chan outcome)
	go func() { done <- readAll(r) }()
	return <-done
}

func sameOutcome(a, b outcome) bool {
	return bytes.Equal(a.result, b.result) && fmt.Sprint(a.err) == fmt.Sprint(b.err) && a.panicked == b.panicked
}

func TestReadAllKeepsRangesByOffset(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	_, label, finish := sampledRequest(t)
	defer finish()
	body := func(n int, repeat read, reads ...read) *scripted {
		return &scripted{data: payload(n), label: label, repeat: repeat, reads: reads}
	}
	fill := read{size: -1}
	whole := func(n uint32) []heapranges.Range { return []heapranges.Range{{Len: n, Origin: label, Flags: 2}} }
	observersPerCall := uint64(1)
	check := func(name string, reader *scripted, want []heapranges.Range, sizes ...int) []byte {
		t.Helper()
		claims := knobs.Claims()
		got := readAll(reader)
		if got.err != nil || got.panicked != "" || !bytes.Equal(got.result, reader.data) {
			t.Fatalf("%s: %d bytes, error %v, panic %q", name, len(got.result), got.err, got.panicked)
		}
		if len(sizes) != 0 && !slices.Equal(reader.sizes, sizes) {
			t.Fatalf("%s: read sizes %v, want %v", name, reader.sizes, sizes)
		}
		if ranges := rangesOf(got.result); !slices.Equal(ranges, want) {
			t.Fatalf("%s: ranges %+v, want %+v", name, ranges, want)
		}
		if knobs.Claims() != claims+observersPerCall || knobs.FreeObservers() != heapranges.MaxOwners {
			t.Fatalf("%s: %d observers claimed, %d free", name, knobs.Claims()-claims, knobs.FreeObservers())
		}
		return got.result
	}

	check("one chunk", body(400, fill), whole(400), 400)
	check("three pieces", body(868, fill), whole(868), 512, 256, 100)
	mixed := body(868, fill, read{size: -1, clean: true}, fill, fill)
	check("clean first chunk", mixed, []heapranges.Range{{Off: 512, Len: 356, Origin: label, Flags: 2}}, 512, 256, 100)
	check("40 KiB in small reads", body(40<<10, read{size: 512}), whole(40<<10))

	// 70 labelled pieces of 64 bytes with 70 clean pieces between them: the log keeps 63 ranges.
	pieces := body(70*128, read{size: 64})
	for i := range 140 {
		pieces.reads = append(pieces.reads, read{size: 64, clean: i%2 == 1})
	}
	// io.ReadAll can give a buffer that is smaller than a piece: the rest of the piece comes in the next read.
	var want []heapranges.Range
	for i := range uint32(63) {
		want = append(want, heapranges.Range{Off: i * 128, Len: 64, Origin: label, Flags: 2})
	}
	want = append(want, heapranges.Range{Off: 63 * 128, Len: 7 * 128, Origin: 1 << 54, Flags: 2})
	check("alternating pieces", pieces, want)

	zero := read{}
	result := check("zero-byte reads", body(2000, fill, zero, zero, zero, fill, fill, fill, zero, fill, fill), whole(2000), 0, 0, 0, 512, 256, 384, 0, 576, 272)
	if plain := original(body(2000, fill, zero, zero, zero, fill, fill, fill, zero, fill, fill)); !bytes.Equal(plain.result, result) {
		t.Fatal("zero-byte reads: the result differs from the original function")
	}

	// A reader that breaks the contract gives the result or the panic of the original function.
	for name, broken := range map[string]func(p []byte) int{
		"negative count":  func([]byte) int { return -1 },
		"count over size": func(p []byte) int { return len(p) + 1 },
	} {
		wrapped := readAll(body(2000, fill, fill, read{result: broken}))
		plain := original(body(2000, fill, fill, read{result: broken}))
		if !sameOutcome(wrapped, plain) || knobs.FreeObservers() != heapranges.MaxOwners {
			t.Fatalf("%s: wrapped %+v, original %+v, %d observers free", name, wrapped, plain, knobs.FreeObservers())
		}
	}

	// A reader that panics on its third read gives the same panic, and its observer is free again.
	panics := func() *scripted { return body(2000, fill, fill, fill, read{before: func() { panic("third read") }}) }
	if wrapped, plain := readAll(panics()), original(panics()); !sameOutcome(wrapped, plain) || wrapped.panicked != "third read" || knobs.FreeObservers() != heapranges.MaxOwners {
		t.Fatalf("panic: wrapped %+v, original %+v, %d observers free", wrapped, plain, knobs.FreeObservers())
	}

	// A goroutine with no owner runs the original function only.
	claims := knobs.Claims()
	if plain := original(body(2000, fill)); len(plain.result) != 2000 || knobs.Claims() != claims || len(rangesOf(plain.result)) != 0 {
		t.Fatalf("no owner: %d observers claimed, ranges %+v", knobs.Claims()-claims, rangesOf(plain.result))
	}

	// A reader that calls io.ReadAll in its Read uses 2 observers at the same time.
	var inner outcome
	nested := body(2000, fill, read{size: -1, before: func() {
		if knobs.FreeObservers() != heapranges.MaxOwners-1 {
			t.Errorf("nested: %d observers free in the outer read", knobs.FreeObservers())
		}
		inner = readAll(body(1500, fill))
	}})
	observersPerCall = 2
	check("nested outer", nested, whole(2000))
	observersPerCall = 1
	if !slices.Equal(rangesOf(inner.result), whole(1500)) {
		t.Fatalf("nested inner: ranges %+v", rangesOf(inner.result))
	}

	// With every observer in use, the original function runs: the bytes are the same, and the labels are lost.
	release := knobs.HoldObservers()
	claims, busy := knobs.Claims(), telemetry.TaintDropped[telemetry.OwnerBusy].Load()
	full := readAll(body(2000, fill))
	release()
	if !bytes.Equal(full.result, payload(2000)) || len(rangesOf(full.result)) != 0 || knobs.Claims() != claims ||
		telemetry.TaintDropped[telemetry.OwnerBusy].Load()-busy != 1 || knobs.FreeObservers() != heapranges.MaxOwners {
		t.Fatalf("full observer set: ranges %+v, %d claims, busy +%d, %d free", rangesOf(full.result), knobs.Claims()-claims, telemetry.TaintDropped[telemetry.OwnerBusy].Load()-busy, knobs.FreeObservers())
	}
	check("after release", body(2000, fill), whole(2000))

	// The wrapper adds no allocation to a call.
	clean := payload(3000)
	reader := bytes.NewReader(clean)
	run := func() {
		reader.Reset(clean)
		if result, err := io.ReadAll(reader); err != nil || len(result) != len(clean) {
			t.Error("clean read failed")
		}
	}
	claims = knobs.Claims()
	wrapped := testing.AllocsPerRun(100, run)
	if knobs.Claims() == claims {
		t.Fatal("allocations: the wrapper did not run")
	}
	self := heapranges.GoroutineOwner()
	heapranges.SetGoroutineOwner(heapranges.NoOwner)
	plain := testing.AllocsPerRun(100, run)
	heapranges.SetGoroutineOwner(self)
	if wrapped != plain {
		t.Fatalf("allocations: %v with the wrapper, %v with the original function", wrapped, plain)
	}
}

func TestReadAllKeepsOnlyRangesOfItsOwner(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	_, other, finishOther := sampledRequest(t)
	defer finishOther()
	_, label, finish := sampledRequest(t)
	defer finish()
	if other.Owner() == label.Owner() {
		t.Fatal("the 2 requests have the same owner")
	}
	fill := read{size: -1}
	got := readAll(&scripted{data: payload(2000), label: other, repeat: fill})
	if want := []heapranges.Range{{Len: 2000, Flags: 2}}; !slices.Equal(rangesOf(got.result), want) {
		t.Fatalf("ranges of another owner: %+v, want %+v", rangesOf(got.result), want)
	}
	got = readAll(&scripted{data: payload(2000), label: label, repeat: fill})
	if want := []heapranges.Range{{Len: 2000, Origin: label, Flags: 2}}; !slices.Equal(rangesOf(got.result), want) {
		t.Fatalf("ranges of this owner: %+v, want %+v", rangesOf(got.result), want)
	}
}

func TestReadAllSelfTest(t *testing.T) {
	if !runChild(t) {
		if !strings.Contains(childOutput, "io.ReadAll taint propagation disabled") {
			t.Fatalf("no log line names the wrapper: %s", childOutput)
		}
		return
	}
	if !knobs.Ready() || telemetry.HeapTaintProbeFailures.Load() != 0 {
		t.Fatalf("self-test: ready %t, %d failures", knobs.Ready(), telemetry.HeapTaintProbeFailures.Load())
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	_, label, finish := sampledRequest(t)
	defer finish()
	read := func() []heapranges.Range {
		got := readAll(&scripted{data: payload(2000), label: label, repeat: read{size: -1}})
		if got.err != nil || !bytes.Equal(got.result, payload(2000)) {
			t.Fatalf("read: %d bytes, error %v", len(got.result), got.err)
		}
		return rangesOf(got.result)
	}
	if want := []heapranges.Range{{Len: 2000, Origin: label, Flags: 2}}; !slices.Equal(read(), want) {
		t.Fatal("the wrapper does not keep the ranges before the forced failure")
	}

	// A failed self-test turns off only this wrapper: the runtime hooks still work.
	knobs.FailSelfTest()
	claims := knobs.Claims()
	if knobs.Ready() || telemetry.HeapTaintProbeFailures.Load() != 1 {
		t.Fatalf("forced failure: ready %t, %d failures", knobs.Ready(), telemetry.HeapTaintProbeFailures.Load())
	}
	if ranges := read(); len(ranges) != 0 || knobs.Claims() != claims {
		t.Fatalf("the wrapper still runs: ranges %+v, %d observers claimed", ranges, knobs.Claims()-claims)
	}
	labelled = strings.Clone("concatenated")
	if heapranges.SetLabel(unsafe.Pointer(unsafe.StringData(labelled)), uintptr(len(labelled)), label, heapranges.Immutable) != heapranges.SetComplete { //nolint:gosec // The string stays live through the call.
		t.Fatal("cannot label the value")
	}
	joined = "prefix-" + labelled
	if !heapranges.Any(unsafe.Pointer(unsafe.StringData(joined)), uintptr(len(joined))) { //nolint:gosec // The string stays live through the call.
		t.Fatal("the runtime hooks stopped with the wrapper")
	}
}

// TestReadAllExecutedPropagation checks that the count of the executed propagations has 1 for each io.ReadAll
// call in a request that is analyzed, with clean bytes and with tainted bytes, and 0 in other cases.
func TestReadAllExecutedPropagation(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	_, label, finish := sampledRequest(t)
	defer finish()
	count := func(call func()) uint64 {
		before := telemetry.ExecutedPropagation.Load()
		call()
		return telemetry.ExecutedPropagation.Load() - before
	}
	// The scripted reader has no hook, so it adds no call.
	readTainted := func() {
		if got := readAll(&scripted{data: payload(2000), label: label, repeat: read{size: -1}}); got.err != nil || len(got.result) != 2000 {
			t.Errorf("read: %d bytes, error %v", len(got.result), got.err)
		}
	}
	readClean := func() {
		if got := readAll(&scripted{data: payload(2000), repeat: read{size: -1, clean: true}}); got.err != nil || len(got.result) != 2000 {
			t.Errorf("clean read: %d bytes, error %v", len(got.result), got.err)
		}
	}
	// outside runs call on a goroutine that has no request owner.
	outside := func(call func()) func() {
		return func() {
			done := make(chan struct{})
			go func() {
				defer close(done)
				call()
			}()
			<-done
		}
	}
	for i, call := range []func(){readTainted, readClean, readTainted} {
		if got := count(call); got != 1 {
			t.Errorf("call %d in a request: %d calls counted, want 1", i+1, got)
		}
	}
	if got := count(outside(readTainted)); got != 0 {
		t.Errorf("1 call on a goroutine with no request: %d calls counted", got)
	}
	// The self-test goes through the wrapper. It runs when the process starts, with no request.
	if got := count(outside(knobs.FailSelfTest)); got != 0 || knobs.Ready() {
		t.Errorf("self-test: %d calls counted, ready %t", got, knobs.Ready())
	}
}

// The globals keep the test values on the heap: the heap range API hides its pointers from escape analysis.
var labelled, joined string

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
