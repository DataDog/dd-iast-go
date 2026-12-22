// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package overhead_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/des"  //nolint:gosec // Intentionally weak: this benchmarks the IAST sink.
	"crypto/md5"  //nolint:gosec // Intentionally weak: this benchmarks the IAST sink.
	"crypto/sha1" //nolint:gosec // Intentionally weak: this benchmarks the IAST sink.
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/spans"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)

var (
	resultInt  atomic.Int64
	md5Result  [md5.Size]byte
	sha1Result [sha1.Size]byte
	desResult  any
)

var loweringString string
var loweringBytes []byte
var loweringRunes []rune
var loweringCapacity int
var smallBenchmarkSources [2][]byte

//go:noinline
func concat(a, b string) { loweringString = a + b }

//go:noinline
func concatBytes(a, b string) { loweringBytes = []byte(a + b) }

//go:noinline
func byteString(a []byte) { loweringString = string(a) }

//go:noinline
func stringBytes(a string) { loweringBytes = []byte(a) }

//go:noinline
func stringRunes(a string) { loweringRunes = []rune(a) }

//go:noinline
func runeString(a []rune) { loweringString = string(a) }

//go:noinline
func grow(a []byte) { loweringBytes = append(a, 1) }

//go:noinline
func growBuffer(a []byte) {
	for i := 0; i < 2; i++ {
		a = append(a, 1)
	}
	loweringCapacity = cap(a)
	loweringBytes = a
}

// taintExpected reports whether the runner started this process as a woven variant with taint tracking on. Such
// a process must not measure a workload with no taint: the result would have the name of a tainted workload.
func taintExpected() bool {
	mode := os.Getenv("DD_IAST_BENCH_TAINT")
	return os.Getenv("DD_IAST_BENCH_EXPECT") == "iast" && (mode == "on" || mode == "sampled-out")
}

// requireTracking fails the benchmark when the process must have taint tracking, and has none.
func requireTracking(b *testing.B) {
	b.Helper()
	if taintExpected() && !heapranges.Enabled() {
		b.Fatal("taint tracking is not active in a process that the runner started with taint tracking on")
	}
}

// labelInput labels the n bytes at p as the tainted input of a workload, and removes the label at the end of
// the benchmark. In a process with no taint tracking (the control variant, or taint tracking off), it does
// nothing: the workload then runs the same operations on the same bytes.
func labelInput(b *testing.B, p unsafe.Pointer, n uintptr) {
	b.Helper()
	requireTracking(b)
	if !heapranges.Enabled() {
		return
	}
	if !heapranges.Set(p, n, 1, heapranges.Immutable) || !heapranges.Any(p, n) {
		b.Fatal("the input of the workload has no label")
	}
	b.Cleanup(func() { heapranges.Clear(p, n) })
}

// BenchmarkRuntimeLowerings measures the string and slice operations that have a runtime hook. The
// sub-benchmarks of "tainted" run the same operations on an input with a label, when taint tracking is on.
func BenchmarkRuntimeLowerings(b *testing.B) {
	runtimeLowerings(b, false, func() {})
	b.Run("tainted", func(b *testing.B) { runtimeLowerings(b, true, func() {}) })
}

// BenchmarkRuntimeLoweringsCounted runs the operations of BenchmarkRuntimeLowerings in a request, with the count
// of the hook invocations on: this is the cost of the debug telemetry verbosity. The count needs taint
// tracking: in the other processes, the workload is the same as BenchmarkRuntimeLowerings.
func BenchmarkRuntimeLoweringsCounted(b *testing.B) {
	requireTracking(b)
	heapranges.SetExecutedCount(true)
	defer heapranges.SetExecutedCount(false)
	// The inputs are clean, so no hook reads the owner: an owner that no request started is sufficient.
	runtimeLowerings(b, false, func() { heapranges.SetGoroutineOwner(heapranges.OwnerOf(heapranges.MaxOwners-1, 1)) })
}

// runtimeLowerings calls enter at the start of each sub-benchmark, on the goroutine that testing starts for it.
func runtimeLowerings(b *testing.B, tainted bool, enter func()) {
	data := make([]byte, 64)
	runes := make([]rune, 64)
	for i := range data {
		data[i], runes[i] = 'a', 'a'
	}
	s := string(data)
	records := 0
	if tainted {
		records = operationRecords
		labelInput(b, unsafe.Pointer(unsafe.SliceData(data)), uintptr(len(data)))                           //nolint:gosec // The input stays live for the benchmark.
		labelInput(b, unsafe.Pointer(unsafe.StringData(s)), uintptr(len(s)))                                //nolint:gosec // The input stays live for the benchmark.
		labelInput(b, unsafe.Pointer(unsafe.SliceData(runes)), uintptr(len(runes))*unsafe.Sizeof(runes[0])) //nolint:gosec // The input stays live for the benchmark.
	}
	operations := []struct {
		name string
		fn   func()
	}{
		{"concat", func() { concat(s, s) }},
		{"concatbytes", func() { concatBytes(s, s) }},
		{"bytestostring", func() { byteString(data) }},
		{"stringtobytes", func() { stringBytes(s) }},
		{"stringtorunes", func() { stringRunes(s) }},
		{"runestostring", func() { runeString(runes) }},
		{"grow", func() { grow(data[:64:64]) }},
		{"growbuf", func() { growBuffer(data[:2:2]) }},
	}
	for _, op := range operations {
		b.Run(op.name, func(b *testing.B) {
			enter()
			b.ReportAllocs()
			taintLoop(b, records, op.fn)
		})
	}
	resultInt.Store(int64(loweringCapacity))
	runtime.KeepAlive(data)
	runtime.KeepAlive(runes)
}

//go:noinline
func consumeSmallBytes(value []byte) byte { return value[0] }

//go:noinline
func smallStringBytes(value string) byte {
	bytes := []byte(value)
	bytes[0] ^= 1
	return consumeSmallBytes(bytes)
}

func BenchmarkSmallStringBytes(b *testing.B) {
	for i, name := range []string{"clean", "tainted"} {
		b.Run(name, func(b *testing.B) {
			smallBenchmarkSources[i] = make([]byte, 8)
			data := smallBenchmarkSources[i]
			copy(data, "abcdefgh")
			if i == 1 {
				labelInput(b, unsafe.Pointer(unsafe.SliceData(data)), uintptr(len(data))) //nolint:gosec // The source stays live for the benchmark.
			}
			value := unsafe.String(unsafe.SliceData(data), len(data)) //nolint:gosec // The source stays live for the benchmark.
			b.ReportAllocs()
			var result byte
			taintLoop(b, i*operationRecords, func() { result = smallStringBytes(value) })
			resultInt.Store(int64(result))
			runtime.KeepAlive(data)
		})
	}
}

func BenchmarkHealth(b *testing.B) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})

	b.ReportAllocs()
	for b.Loop() {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/health", nil))
		resultInt.Store(int64(recorder.Body.Len()))
	}
}

func BenchmarkRequestProcessing(b *testing.B) {
	handler := requestHandler()
	body := url.Values{"name": {"Ada Lovelace"}, "role": {"engineer"}}.Encode()

	b.ReportAllocs()
	for b.Loop() {
		req := httptest.NewRequest(http.MethodPost, "/profile?id=1843&format=json", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Request-ID", "benchmark-request")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		resultInt.Store(int64(recorder.Body.Len()))
	}
}

func BenchmarkRequestProcessingParallel(b *testing.B) {
	handler := requestHandler()
	body := url.Values{"name": {"Ada Lovelace"}, "role": {"engineer"}}.Encode()

	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodPost, "/profile?id=1843&format=json", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-Request-ID", "benchmark-request")
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)
			resultInt.Store(int64(recorder.Body.Len()))
		}
	})
}

func BenchmarkHTTPRoundTrip(b *testing.B) {
	body := url.Values{"name": {"Ada Lovelace"}, "role": {"engineer"}}.Encode()
	server := httptest.NewServer(requestHandler())
	b.Cleanup(server.Close)
	client := server.Client()
	mt := mocktracer.Start()
	b.Cleanup(mt.Stop)

	b.ReportAllocs()
	b.ResetTimer()
	taintLoop(b, requestRecords, func() {
		req, err := http.NewRequest(http.MethodPost, server.URL+"/profile?id=1843&format=json", strings.NewReader(body))
		if err != nil {
			b.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Request-ID", "benchmark-request")
		response, err := client.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, response.Body); err != nil {
			_ = response.Body.Close()
			b.Fatal(err)
		}
		if err := response.Body.Close(); err != nil {
			b.Fatal(err)
		}
		mt.Reset()
	})
}

func BenchmarkWeakHashNoActiveSpan(b *testing.B) {
	payload := []byte("representative request payload")

	b.ReportAllocs()
	for b.Loop() {
		md5Result = md5.Sum(payload) //nolint:gosec // Intentionally weak: this benchmarks the IAST sink.
	}
}

func BenchmarkWeakHashActiveSpan(b *testing.B) {
	payload := []byte("representative request payload")
	mt := mocktracer.Start()
	b.Cleanup(mt.Stop)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		// Start the span explicitly (not with a "//dd:span" directive, which is
		// an Orchestrion feature), so that both tools measure the same code.
		func() {
			span, _ := tracer.StartSpanFromContext(context.Background(), "benchmark.request")
			defer span.Finish()
			sha1Result = sha1.Sum(payload) //nolint:gosec // Intentionally weak: this benchmarks the IAST sink.
		}()
		// The mock tracer retains finished spans. Reset on every operation to keep
		// retained memory bounded independently of b.N.
		mt.Reset()
	}
}

func BenchmarkWeakCipherNoActiveSpan(b *testing.B) {
	key := []byte("12345678")

	b.ReportAllocs()
	for b.Loop() {
		block, err := des.NewCipher(key) //nolint:gosec // Intentionally weak: this benchmarks the IAST sink.
		if err != nil {
			b.Fatal(err)
		}
		desResult = block
	}
}

func BenchmarkWeakCipherActiveSpan(b *testing.B) {
	key := []byte("12345678")
	mt := mocktracer.Start()
	b.Cleanup(mt.Stop)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		func() {
			span, _ := tracer.StartSpanFromContext(context.Background(), "benchmark.request")
			defer span.Finish()
			block, err := des.NewCipher(key) //nolint:gosec // Intentionally weak: this benchmarks the IAST sink.
			if err != nil {
				b.Fatal(err)
			}
			desResult = block
		}()
		mt.Reset()
	}
}

// taintLoss is the taint that a process lost: the labels that were dropped, and the bytes of taint memory that
// the runtime cannot use again.
type taintLoss struct {
	// tracking is false when taint tracking was not active at the time of the read.
	tracking bool
	// expected is true in a process that the runner started as a woven variant with taint tracking on.
	expected bool
	// drops has the dropped labels for each reason of the telemetry, and then the writes that the runtime
	// dropped.
	drops     [len(telemetry.TaintDropped) + 1]uint64
	lostBytes uint64
}

// readTaintLoss is a variable so that a test can give the losses of a process.
var readTaintLoss = func() (loss taintLoss) {
	loss.tracking = heapranges.Enabled()
	loss.expected = taintExpected()
	for i := range telemetry.TaintDropped {
		loss.drops[i] = telemetry.TaintDropped[i].Load()
	}
	loss.drops[len(telemetry.TaintDropped)] = heapranges.DroppedWrites()
	stats := heapranges.ReadMemoryStats()
	loss.lostBytes = stats.Lost.Retirement + stats.Lost.Reclaim + stats.Lost.Table
	return loss
}

// since compares the losses of a process with a read at an earlier time. It returns the labels that were
// dropped and the bytes that were lost after that time, and a description of the loss, which is empty when
// there is none. Taint tracking that stopped after the earlier read is a loss: the breaker of the runtime
// turns it off for good, and the work after that has no label. Taint tracking that was already off at the
// earlier read is a loss too, in a process that must have it: the breaker can trip before a workload starts.
func (before taintLoss) since(now taintLoss) (drops, lostBytes uint64, description string) {
	if !before.tracking {
		if before.expected {
			return 0, 0, "taint tracking was not active at the start"
		}
		return 0, 0, ""
	}
	var reasons []string
	for i := range now.drops {
		if count := now.drops[i] - before.drops[i]; count != 0 {
			drops += count
			reason := "runtime_writes"
			if i < len(telemetry.TaintDropReasons) {
				reason = telemetry.TaintDropReasons[i]
			}
			reasons = append(reasons, reason+"="+strconv.FormatUint(count, 10))
		}
	}
	lostBytes = now.lostBytes - before.lostBytes
	switch {
	case !now.tracking:
		description = "taint tracking stopped"
	case drops != 0 || lostBytes != 0:
		description = fmt.Sprintf("%d labels dropped (%s), %d bytes of taint memory lost", drops, strings.Join(reasons, ", "), lostBytes)
	}
	return drops, lostBytes, description
}

// report adds the loss since before to the result, for each iteration, when taint tracking was on at that
// time. It returns the description of the loss, which is empty when there is none.
func (before taintLoss) report(b *testing.B) string {
	drops, lostBytes, description := before.since(readTaintLoss())
	if before.tracking {
		b.ReportMetric(float64(drops)/float64(b.N), "taint-drops/op")
		b.ReportMetric(float64(lostBytes)/float64(b.N), "taint-lost-bytes/op")
	}
	return description
}

// withoutLoss runs a setup step of a workload, and fails the benchmark when the process lost taint during the
// step: the timed loop checks only its own losses.
func withoutLoss(tb testing.TB, step func()) {
	tb.Helper()
	before := readTaintLoss()
	step()
	if _, _, loss := before.since(readTaintLoss()); loss != "" {
		tb.Fatal("the process lost taint during the setup of the workload: " + loss)
	}
}

const (
	// maxBatchRecords is the number of label records that the iterations of one batch free, at most. The
	// runtime puts each freed record in a queue of 1 024 entries for each processor
	// (ddiastRetirementCapacity in internal/taint/heapranges/runtime_inject.go), and it loses the record for
	// good when the queue is full. A worker empties the queues every 10 ms. A batch uses half of one queue.
	maxBatchRecords = 512
	// workerPeriod is the time between 2 passes of the worker (internal/taint/heapranges/worker.go).
	workerPeriod = 10 * time.Millisecond
)

// batched reports whether the workloads that make labels must run in batches: the runner started the process
// in mode "on", or the process has taint tracking and no runner started it. The control variant of mode "on"
// runs in batches too, so that the 2 variants do the same work between their timed parts.
func batched() bool {
	mode := os.Getenv("DD_IAST_BENCH_TAINT")
	return mode == "on" || (mode == "" && heapranges.Enabled())
}

// settle gives the runtime the time to take back the memory of the labels that died. The timer must be
// stopped. The collection makes the dead labelled objects of the batch die now, when they are fewer than the
// queue holds, and not all together in a later collection.
func settle(b *testing.B) {
	b.Helper()
	runtime.GC()
	time.Sleep(workerPeriod)
	if !heapranges.Enabled() {
		return
	}
	for deadline := time.Now().Add(5 * time.Second); heapranges.ReadMemoryStats().PendingBytes != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			b.Fatal("the runtime did not take back the memory of the dead labels in 5 seconds")
		}
	}
}

// taintLoop is the timed loop of a workload whose iteration frees the given number of label records (0 for a
// workload with no label). A loop with no pause frees records faster than the runtime takes back their
// memory: the labels are then dropped, and the loop measures the cost of a dropped label. So in mode "on", the
// loop stops after each batch of iterations, and waits for the runtime with the timer stopped. The benchmark
// fails when the process lost taint during the loop: its result is then not the cost of taint.
func taintLoop(b *testing.B, records int, iteration func()) {
	b.Helper()
	if records == 0 || !batched() {
		for b.Loop() {
			iteration()
		}
		return
	}
	batch := max(1, maxBatchRecords/records)
	settle(b)
	before := readTaintLoss()
	for done := 1; b.Loop(); done++ {
		iteration()
		if done%batch == 0 {
			b.StopTimer()
			settle(b)
			b.StartTimer()
		}
	}
	b.StopTimer()
	settle(b)
	if loss := before.report(b); loss != "" {
		b.Fatal("the process lost taint during the workload: " + loss)
	}
}

// The number of label records that one iteration of a workload frees, at most. An iteration frees one record
// for each labelled object that it drops, and one more for each write that changes the label of an object
// (for example, each write to a labelled strings.Builder). The values are 2 times the measured ones or more.
const (
	operationRecords = 4
	formatRecords    = 16
	buildRecords     = 32
	requestRecords   = 64
	// sinkPartRecords is for each request value in the query of BenchmarkSQLSink.
	sinkPartRecords = 8
)

const sourcesRequest = "POST /users/1843?id=query-value&format=json HTTP/1.1\r\nHost: example.test\r\n" +
	"Content-Type: application/x-www-form-urlencoded\r\nCookie: sid=session-value; theme=dark\r\nX-Request-ID: benchmark-request\r\n" +
	"Content-Length: 31\r\n\r\nname=Ada+Lovelace&role=engineer"

// BenchmarkHTTPRequestSources measures the hooks of the net/http request sources. The handler reads request
// data with each accessor that has a hook.
//
//   - "clean": the request is not traced, so its data has no taint.
//   - "tainted": the dd-trace-go net/http integration traces the request, so IAST labels its data when taint
//     tracking is on.
//
// In mode "off" of the runner, the workloads compare the hooks with the gate off to the control. In mode "on",
// the data of the traced request has labels.
func BenchmarkHTTPRequestSources(b *testing.B) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /users/{id}", func(_ http.ResponseWriter, req *http.Request) {
		size := len(req.URL.Query().Get("id")) + len(req.FormValue("format")) + len(req.PostFormValue("name")) +
			len(req.PathValue("id")) + len(req.Header.Get("X-Request-ID")) + len(req.Cookies()) + len(req.CookiesNamed("theme"))
		if cookie, err := req.Cookie("sid"); err == nil {
			size += len(cookie.Value)
		}
		resultInt.Store(int64(size))
	})
	for _, workload := range []struct {
		name    string
		handler http.Handler
		records int
	}{{"clean", mux, 0}, {"tainted", httptrace.WrapHandler(mux, "benchmark", "sources"), requestRecords}} {
		handler := workload.handler
		b.Run(workload.name, func(b *testing.B) {
			mt := mocktracer.Start()
			b.Cleanup(mt.Stop)
			reader := strings.NewReader(sourcesRequest)
			buffered := bufio.NewReader(reader)
			b.ReportAllocs()
			b.ResetTimer()
			taintLoop(b, workload.records, func() {
				reader.Reset(sourcesRequest)
				buffered.Reset(reader)
				req, err := http.ReadRequest(buffered)
				if err != nil {
					b.Fatal(err)
				}
				handler.ServeHTTP(httptest.NewRecorder(), req)
				mt.Reset()
			})
			if resultInt.Load() == 0 {
				b.Fatal("the handler read no request data")
			}
		})
	}
}

// bodyReader gives its data as a request body does: with a label on the bytes of each read, when it has one.
type bodyReader struct {
	data   []byte
	offset int
	label  heapranges.Origin
	// refused is true after a read whose bytes did not get the complete label.
	refused bool
}

func (r *bodyReader) Read(p []byte) (int, error) {
	if r.offset == len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.offset:])
	r.offset += n
	if r.label != 0 {
		start := unsafe.Pointer(unsafe.SliceData(p)) //nolint:gosec // The buffer stays live through the calls.
		heapranges.Clear(start, uintptr(n))
		// Not every refusal adds to a drop counter of the runtime.
		if heapranges.SetLabel(start, uintptr(n), r.label, heapranges.Exposed) != heapranges.SetComplete {
			r.refused = true
		}
	}
	return n, nil
}

// readsPerRequest is the number of iterations of BenchmarkReadAll in one request. A request keeps the copy of
// the labelled bytes that the application can write for its first 64 KiB only: after that, a label of the
// body is partial. 16 results of 3 250 bytes stay below this limit.
const readsPerRequest = 16

// BenchmarkReadAll measures the io.ReadAll hook on a result of several chunks, inside traced requests.
//
//   - "clean": the bytes have no taint.
//   - "tainted": each read sets the label of the request body on its bytes, when taint tracking is on.
//
// In mode "off" of the runner, the workloads compare the hook with the gate off to the control. In mode "on",
// the bytes of the "tainted" workload have labels.
func BenchmarkReadAll(b *testing.B) {
	data := []byte(strings.Repeat("request body ", 250))
	for _, name := range []string{"clean", "tainted"} {
		b.Run(name, func(b *testing.B) {
			mt := mocktracer.Start()
			b.Cleanup(mt.Stop)
			tainted := name == "tainted"
			wait := tainted && batched()
			if wait {
				settle(b)
			}
			before := readTaintLoss()
			b.ReportAllocs()
			for done := false; !done; {
				ran := false
				// The hook wraps io.ReadAll only in a goroutine that serves an analyzed request.
				httptrace.WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
					ran = true
					reader := &bodyReader{data: data}
					if tainted {
						requireTracking(b)
					}
					if tainted && heapranges.Enabled() {
						seed := []byte("body")
						p := unsafe.Pointer(unsafe.SliceData(seed)) //nolint:gosec // The seed stays live through the calls.
						if !owner.AddSource(req.Context(), p, uintptr(len(seed)), heapranges.Immutable, constants.OriginHttpRequestBody, "", "body") {
							b.Fatal("cannot make the body source")
						}
						ranges := heapranges.Ranges(p, uintptr(len(seed)), nil)
						if len(ranges) == 0 {
							b.Fatal("the body source has no range")
						}
						reader.label = ranges[0].Origin
					}
					b.StartTimer()
					for range readsPerRequest {
						if !b.Loop() {
							done = true
							break
						}
						reader.offset = 0
						result, err := io.ReadAll(reader)
						if err != nil || len(result) != len(data) {
							b.Fatal("read failed")
						}
						resultInt.Store(int64(len(result)))
					}
					b.StopTimer()
					if reader.refused {
						b.Fatal("a read of the body did not get its complete label")
					}
				}), "benchmark", "readall").ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/read", nil))
				if !ran {
					b.Fatal("the handler did not run")
				}
				mt.Reset()
				if wait {
					settle(b)
				}
			}
			if !wait {
				return
			}
			if loss := before.report(b); loss != "" {
				b.Fatal("the process lost taint during the workload: " + loss)
			}
		})
	}
}

func requestHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_ = req.ParseForm()
		response := struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			Role      string `json:"role"`
			RequestID string `json:"request_id"`
		}{
			ID:        strings.TrimSpace(req.FormValue("id")),
			Name:      strings.ToUpper(strings.TrimSpace(req.FormValue("name"))),
			Role:      strings.ToLower(strings.TrimSpace(req.FormValue("role"))),
			RequestID: req.Header.Get("X-Request-ID"),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	})
}

// BenchmarkFmt measures the fmt hooks on the formats that build a query from a value: a copy of a string, a
// padding, a quoted form and a hexadecimal form.
//
// In mode "off" of the runner, the workload compares the hooks with the gate off to the control. In mode "on",
// the value is tainted, so each hook does its range work.
func BenchmarkFmt(b *testing.B) {
	data := []byte(strings.Repeat("value ", 8))
	labelInput(b, unsafe.Pointer(unsafe.SliceData(data)), uintptr(len(data))) //nolint:gosec // The value stays live through the benchmark.
	value := unsafe.String(unsafe.SliceData(data), len(data))                 //nolint:gosec // The value stays live through the benchmark.
	const number = 12345
	for _, shape := range []struct {
		name   string
		format func() string
	}{
		{"string-and-number", func() string { return fmt.Sprintf("SELECT * FROM t WHERE a = '%s' AND b = %d", value, number) }},
		{"padding", func() string { return fmt.Sprintf("%-60s|%8d", value, number) }},
		{"quoted", func() string { return fmt.Sprintf("%q", value) }},
		{"hexadecimal", func() string { return fmt.Sprintf("%x", value) }},
	} {
		b.Run(shape.name, func(b *testing.B) {
			b.ReportAllocs()
			taintLoop(b, formatRecords, func() { resultInt.Store(int64(len(shape.format()))) })
		})
	}
}

// BenchmarkStringsAndBytes measures the strings and bytes hooks on the calls that build a query from a value:
// writes to a strings.Builder and to a bytes.Buffer, a join, a replacement and a case change.
//
// In mode "off" of the runner, the workload compares the hooks with the gate off to the control. In mode "on",
// the value is tainted, so each hook does its range work.
func BenchmarkStringsAndBytes(b *testing.B) {
	data := []byte(strings.Repeat("value ", 8))
	labelInput(b, unsafe.Pointer(unsafe.SliceData(data)), uintptr(len(data))) //nolint:gosec // The value stays live through the benchmark.
	value := unsafe.String(unsafe.SliceData(data), len(data))                 //nolint:gosec // The value stays live through the benchmark.
	parts := []string{"SELECT * FROM t WHERE a = '", value, "' AND b = '", value, "'"}
	var buffer bytes.Buffer
	for _, shape := range []struct {
		name string
		call func() int
	}{
		{"builder", func() int {
			var builder strings.Builder
			builder.Grow(160)
			for _, part := range parts {
				builder.WriteString(part)
			}
			return len(builder.String())
		}},
		{"join", func() int { return len(strings.Join(parts, "")) }},
		{"buffer", func() int {
			buffer.Reset()
			for _, part := range parts {
				buffer.WriteString(part)
			}
			buffer.WriteByte(';')
			return buffer.Len()
		}},
		{"replace", func() int { return len(strings.ReplaceAll(value, " ", "_")) }},
		{"upper", func() int { return len(strings.ToUpper(value)) }},
	} {
		b.Run(shape.name, func(b *testing.B) {
			b.ReportAllocs()
			taintLoop(b, buildRecords, func() { resultInt.Store(int64(shape.call())) })
		})
	}
}

// discardDriver is a database/sql driver that accepts each statement and does nothing, so that a workload
// measures the SQL sink and not a database.
type discardDriver struct{}

func (discardDriver) Open(string) (driver.Conn, error) { return discardConn{}, nil }

type discardConn struct{}

func (discardConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (discardConn) Close() error                        { return nil }
func (discardConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }

func (discardConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.ResultNoRows, nil
}

var discardDB = func() *sql.DB {
	sql.Register("overhead-discard", discardDriver{})
	db, err := sql.Open("overhead-discard", "")
	if err != nil {
		panic(err)
	}
	return db
}()

// sinkRequest is one HTTP request whose handler builds a SQL query and gives it to the SQL sink.
type sinkRequest struct {
	raw     string
	handler http.Handler
	// records is an upper limit: see taintLoop.
	records     int
	capture     bool
	findings    []model.Vulnerability
	queryLen    int
	atEnd       func()
	countLabels bool
}

// newSinkRequest returns a request with the given target, header lines and form body. The handler is traced,
// so IAST labels the request data when taint tracking is on. build makes the query from the request.
func newSinkRequest(target, headers, body string, records int, build func(*http.Request) string) *sinkRequest {
	r := &sinkRequest{
		raw: "POST " + target + " HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\n" +
			"X-Request-ID: benchmark-request\r\n" + headers + "Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body,
		records: records,
	}
	r.handler = httptrace.WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		query := build(req)
		r.queryLen = len(query)
		_, _ = discardDB.ExecContext(req.Context(), query)
		if r.atEnd != nil {
			r.atEnd()
		}
		if !r.capture {
			return
		}
		if span, ok := tracer.SpanFromContext(req.Context()); ok {
			ann := spans.AnnotationFor(span)
			ann.RLock()
			r.findings = append(r.findings[:0], ann.Vulnerabilities...)
			ann.RUnlock()
		}
	}), "benchmark", "sink")
	return r
}

// serve reads the request from its bytes, as a server does, and calls the handler with no network.
func (r *sinkRequest) serve(reader *strings.Reader, buffered *bufio.Reader) error {
	reader.Reset(r.raw)
	buffered.Reset(reader)
	req, err := http.ReadRequest(buffered)
	if err != nil {
		return err
	}
	r.handler.ServeHTTP(httptest.NewRecorder(), req)
	return nil
}

// labelRecords serves the request one time with the timer stopped, in both variants, so that they start the
// timed loop in the same state. In a process with taint tracking, it returns the number of label records that
// the request made, in records of the smallest size (128 bytes); in the other processes, it returns -1. The
// number is the change of the bytes of the records, so it is an estimate: a record with many ranges counts
// for more than 1, and the worker of the runtime can take back bytes during the request.
func (r *sinkRequest) labelRecords(b *testing.B, reader *strings.Reader, buffered *bufio.Reader) float64 {
	b.Helper()
	settle(b)
	var start, end heapranges.MemoryStats
	withoutLoss(b, func() {
		start = heapranges.ReadMemoryStats()
		// The read is in the handler: the end of the request frees the copy of the request body, which is
		// not a label record.
		r.atEnd = func() { end = heapranges.ReadMemoryStats() }
		err := r.serve(reader, buffered)
		r.atEnd = nil
		if err != nil {
			b.Fatal(err)
		}
	})
	settle(b)
	if !heapranges.Enabled() {
		return -1
	}
	return (float64(end.Live.Records+end.PendingBytes) - float64(start.Live.Records+start.PendingBytes)) / 128
}

func (r *sinkRequest) run(b *testing.B, records int, after func()) {
	mt := mocktracer.Start()
	b.Cleanup(mt.Stop)
	reader := strings.NewReader(r.raw)
	buffered := bufio.NewReader(reader)
	labels := -1.0
	if r.countLabels && batched() {
		labels = r.labelRecords(b, reader, buffered)
		mt.Reset()
	}
	b.ReportAllocs()
	b.ResetTimer()
	taintLoop(b, records, func() {
		if err := r.serve(reader, buffered); err != nil {
			b.Fatal(err)
		}
		mt.Reset()
		if after != nil {
			after()
		}
	})
	if labels >= 0 {
		b.ReportMetric(labels, "taint-labels/op")
	}
	if r.queryLen == 0 {
		b.Fatal("the handler made no query")
	}
}

// newTracedRequest returns the request of BenchmarkTracedRequest. Its query has 3 values of the request.
func newTracedRequest() *sinkRequest {
	return newSinkRequest("/users?id=1843", "", "name=Ada+Lovelace", requestRecords, func(req *http.Request) string {
		query := "SELECT * FROM users WHERE id = '" + req.URL.Query().Get("id") + "' AND name = '" + req.FormValue("name") + "'"
		return fmt.Sprintf("%s /* request %s */", query, req.Header.Get("X-Request-ID"))
	})
}

// BenchmarkTracedRequest measures one request of a small web service: the handler reads a query parameter, a
// form value and a header, builds a SQL query from them and runs it. The handler is wrapped explicitly, so
// both tools trace it. With taint tracking on and the request sampled, the query is tainted and the SQL sink
// reports it. With the request not sampled, IAST does not analyze it. "taint-labels/op" is the number of label
// records of one request: with the rate of the runtime worker, it gives the rate of requests that one process
// can sustain.
func BenchmarkTracedRequest(b *testing.B) {
	requireTracking(b)
	request := newTracedRequest()
	request.countLabels = true
	request.run(b, request.records, nil)
}

// BenchmarkTaintBurst measures the request of BenchmarkTracedRequest in a loop with no pause, which frees
// label records faster than the runtime takes back their memory. It shows what a process does above the rate
// that it can sustain: "findings/op" is the share of the requests that report the SQL injection, and the 2
// other metrics are the labels that the process dropped and the taint memory that it lost for good. The
// workload uses up the taint memory of its process, so it runs alone.
func BenchmarkTaintBurst(b *testing.B) {
	requireTracking(b)
	request := newTracedRequest()
	request.capture = heapranges.Enabled()
	found := 0
	before := readTaintLoss()
	request.run(b, 0, func() {
		found += len(request.findings)
		request.findings = request.findings[:0]
	})
	if before.expected && !before.tracking {
		b.Fatal("taint tracking was not active at the start of the workload")
	}
	if before.tracking {
		b.ReportMetric(float64(found)/float64(b.N), "findings/op")
		before.report(b)
		// Dropped labels are the result of this workload. A breaker that turned taint tracking off is not.
		if !heapranges.Enabled() {
			b.Fatal("taint tracking stopped during the workload")
		}
	}
}

// newSQLSinkRequest returns a request whose query has the values of parts headers. With no part, the request
// has 10 such headers, and the query has only constant text. Each value is in its own header: the runtime
// gives a label with no source to a request value that has more than about 36 tainted parts, as a query
// string with many parameters has.
func newSQLSinkRequest(parts int) *sinkRequest {
	names := make([]string, max(parts, 10))
	var headers strings.Builder
	for i := range names {
		names[i] = "X-Item-" + strconv.Itoa(i)
		headers.WriteString(names[i] + ": value-" + strconv.Itoa(i) + "\r\n")
	}
	if parts != 0 {
		names = names[:parts]
	}
	return newSinkRequest("/items", headers.String(), "", requestRecords+sinkPartRecords*parts, func(req *http.Request) string {
		var query strings.Builder
		query.WriteString("SELECT * FROM items WHERE id IN (")
		for i, name := range names {
			if i > 0 {
				query.WriteString(", ")
			}
			query.WriteByte('\'')
			if parts == 0 {
				query.WriteString("constant")
			} else {
				query.WriteString(req.Header.Get(name))
			}
			query.WriteByte('\'')
		}
		query.WriteByte(')')
		return query.String()
	})
}

// BenchmarkSQLSink measures the SQL sink on a query that has many request values. Each iteration is one traced
// request with one query: the limit of vulnerabilities for one request makes the later queries of a request
// cheaper than the first one.
//
//   - "clean": the query has no request data.
//   - "parts-N": the query has N different request values. 10 is the default limit of ranges in a report, and 64
//     is the limit of ranges for one object.
func BenchmarkSQLSink(b *testing.B) {
	requireTracking(b)
	for _, workload := range []struct {
		name  string
		parts int
	}{{"clean", 0}, {"parts-1", 1}, {"parts-10", 10}, {"parts-64", 64}} {
		b.Run(workload.name, func(b *testing.B) {
			request := newSQLSinkRequest(workload.parts)
			request.run(b, request.records, nil)
		})
	}
}

// BenchmarkSnapshotCheck measures the read of the ranges of a labelled buffer that the application can write,
// with the function that the SQL sink uses. Such a label has a copy of the bytes, and the read compares the
// buffer with the copy. 64 KiB is the largest buffer that the read compares. The read makes no label, so the
// loop has no pause.
func BenchmarkSnapshotCheck(b *testing.B) {
	requireTracking(b)
	for _, workload := range []struct {
		name string
		size int
	}{{"4KiB", 4 << 10}, {"64KiB", 64 << 10}} {
		b.Run(workload.name, func(b *testing.B) {
			mt := mocktracer.Start()
			b.Cleanup(mt.Stop)
			buffer := bytes.Repeat([]byte("request body "), workload.size/13+1)[:workload.size]
			p := unsafe.Pointer(unsafe.SliceData(buffer)) //nolint:gosec // The buffer stays live through the calls.
			ran := false
			httptrace.WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
				ran = true
				before := readTaintLoss()
				if heapranges.Enabled() {
					seed := []byte("body")
					sp := unsafe.Pointer(unsafe.SliceData(seed)) //nolint:gosec // The seed stays live through the calls.
					if !owner.AddSource(req.Context(), sp, uintptr(len(seed)), heapranges.Immutable, constants.OriginHttpRequestBody, "", "body") {
						b.Fatal("cannot make the body source")
					}
					ranges := heapranges.Ranges(sp, uintptr(len(seed)), nil)
					if len(ranges) == 0 {
						b.Fatal("the body source has no range")
					}
					if heapranges.SetLabel(p, uintptr(len(buffer)), ranges[0].Origin, heapranges.Exposed) != heapranges.SetComplete {
						b.Fatal("cannot label the buffer")
					}
					defer heapranges.Clear(p, uintptr(len(buffer)))
				}
				var segments [heapranges.MaxRanges]owner.Segment
				found := 0
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					found = len(owner.Attribute(req.Context(), p, uintptr(len(buffer)), segments[:0]))
				}
				b.StopTimer()
				if heapranges.Enabled() && found == 0 {
					b.Fatal("the buffer has no source")
				}
				if loss := before.report(b); loss != "" {
					b.Fatal("the process lost taint during the workload: " + loss)
				}
				resultInt.Store(int64(found))
			}), "benchmark", "snapshot").ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/read", nil))
			if !ran {
				b.Fatal("the handler did not run")
			}
			runtime.KeepAlive(buffer)
		})
	}
}

const smallObject = 64

var liveObjects [][]byte

// allocateObjects fills liveObjects with count new objects of 64 bytes, and labels 1 object in each group of
// every when taint tracking is on (every is 0 for no label). The runtime refuses a label when it has no free
// taint memory, and its worker adds some every 10 ms: the function sleeps for one pass of the worker after
// each group of 2 048 labels.
func allocateObjects(b *testing.B, count, every int) {
	b.Helper()
	label := every != 0 && heapranges.Enabled()
	if cap(liveObjects) < count {
		liveObjects = make([][]byte, count)
	}
	liveObjects = liveObjects[:count]
	labelled := 0
	for i := range liveObjects {
		liveObjects[i] = make([]byte, smallObject)
		if !label || i%every != 0 {
			continue
		}
		if !heapranges.Set(unsafe.Pointer(unsafe.SliceData(liveObjects[i])), smallObject, 1, heapranges.Immutable) { //nolint:gosec // The object is live.
			b.Fatal("the runtime has no taint memory for the labels of the workload")
		}
		if labelled++; labelled%2048 == 0 {
			time.Sleep(workerPeriod)
		}
	}
}

// releaseObjects removes the labels of the live objects in batches, with a wait for the runtime between them,
// and drops the objects.
func releaseObjects(b *testing.B) {
	b.Helper()
	for i, object := range liveObjects {
		heapranges.Clear(unsafe.Pointer(unsafe.SliceData(object)), smallObject) //nolint:gosec // The object is live.
		if heapranges.Enabled() && (i+1)%maxBatchRecords == 0 {
			settle(b)
		}
	}
	liveObjects = nil
	settle(b)
}

// liveHeap collects the dead objects, and returns the bytes of the objects that stay live. The time of a
// collection follows the live heap of the process, which has the objects that the workloads before left: a
// result of a collection is comparable only with a result that has a similar live heap.
func liveHeap() float64 {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return float64(stats.HeapAlloc)
}

var labelShares = []struct {
	name  string
	every int
}{{"tainted-0", 0}, {"tainted-25", 4}}

// BenchmarkFullGC measures a garbage collection of a heap with 100 000 live objects of 64 bytes. "tainted-25"
// labels 1 object in 4. The objects are made one time, before the timed part, and all of them stay live: the
// collection frees no label. "live-heap-bytes" is the live heap of the process before the workload makes its
// objects.
func BenchmarkFullGC(b *testing.B) {
	requireTracking(b)
	for _, share := range labelShares {
		b.Run(share.name, func(b *testing.B) {
			before := readTaintLoss()
			live := liveHeap()
			allocateObjects(b, 100_000, share.every)
			runtime.GC()
			for b.Loop() {
				runtime.GC()
			}
			b.StopTimer()
			b.ReportMetric(live, "live-heap-bytes")
			releaseObjects(b)
			if loss := before.report(b); loss != "" {
				b.Fatal("the process lost taint during the workload: " + loss)
			}
		})
	}
}

// BenchmarkAllocationChurn measures the collection of dead objects: each iteration drops 1 024 objects of 64
// bytes and collects them. "tainted-25" labels 1 object in 4, so the sweep also frees the labels of the dead
// objects. The objects are made with the timer stopped, and each iteration is followed by a wait for the
// runtime (see taintLoop).
func BenchmarkAllocationChurn(b *testing.B) {
	requireTracking(b)
	for _, share := range labelShares {
		b.Run(share.name, func(b *testing.B) {
			settle(b)
			before := readTaintLoss()
			live := liveHeap()
			for b.Loop() {
				b.StopTimer()
				allocateObjects(b, 1024, share.every)
				b.StartTimer()
				clear(liveObjects)
				runtime.GC()
				if batched() {
					b.StopTimer()
					settle(b)
					b.StartTimer()
				}
			}
			b.StopTimer()
			b.ReportMetric(live, "live-heap-bytes")
			liveObjects = nil
			if loss := before.report(b); loss != "" {
				b.Fatal("the process lost taint during the workload: " + loss)
			}
		})
	}
}
