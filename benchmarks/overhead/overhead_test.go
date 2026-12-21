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
	"github.com/DataDog/dd-iast-go/internal/model/constants"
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
	// drops has the dropped labels for each reason of the telemetry, and then the writes that the runtime
	// dropped.
	drops     [len(telemetry.TaintDropped) + 1]uint64
	lostBytes uint64
}

func readTaintLoss() (loss taintLoss) {
	for i := range telemetry.TaintDropped {
		loss.drops[i] = telemetry.TaintDropped[i].Load()
	}
	loss.drops[len(telemetry.TaintDropped)] = heapranges.DroppedWrites()
	stats := heapranges.ReadMemoryStats()
	loss.lostBytes = stats.Lost.Retirement + stats.Lost.Reclaim + stats.Lost.Table
	return loss
}

// report adds the loss since before to the result, for each iteration, when taint tracking is on. It returns
// a description of the loss, which is empty when there is none.
func (before taintLoss) report(b *testing.B) string {
	if !heapranges.Enabled() {
		return ""
	}
	now := readTaintLoss()
	var drops uint64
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
	lostBytes := now.lostBytes - before.lostBytes
	b.ReportMetric(float64(drops)/float64(b.N), "taint-drops/op")
	b.ReportMetric(float64(lostBytes)/float64(b.N), "taint-lost-bytes/op")
	if drops == 0 && lostBytes == 0 {
		return ""
	}
	return fmt.Sprintf("%d labels dropped (%s), %d bytes of taint memory lost", drops, strings.Join(reasons, ", "), lostBytes)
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
	readAllRecords   = 16
	requestRecords   = 64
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
// The runner leaves taint tracking off: it then compares the hooks with the gate off to the control. Run it
// with DD_IAST_TAINT_TRACKING_ENABLED=true to measure the same workloads with taint tracking on.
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
		heapranges.SetLabel(start, uintptr(n), r.label, heapranges.Exposed)
	}
	return n, nil
}

// BenchmarkReadAll measures the io.ReadAll hook on a result of several chunks, inside a traced request.
//
//   - "clean": the bytes have no taint.
//   - "tainted": each read sets the label of the request body on its bytes, when taint tracking is on.
//
// The runner leaves taint tracking off: it then compares the hook with the gate off to the control. Run it
// with DD_IAST_TAINT_TRACKING_ENABLED=true to measure the same workloads with taint tracking on.
func BenchmarkReadAll(b *testing.B) {
	data := []byte(strings.Repeat("request body ", 250))
	for _, name := range []string{"clean", "tainted"} {
		b.Run(name, func(b *testing.B) {
			mt := mocktracer.Start()
			b.Cleanup(mt.Stop)
			// The hook wraps io.ReadAll only in a goroutine that serves an analyzed request.
			var inRequest func()
			httptrace.WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
				reader := &bodyReader{data: data}
				if name == "tainted" && heapranges.Enabled() {
					seed := []byte("body")
					p := unsafe.Pointer(unsafe.SliceData(seed)) //nolint:gosec // The seed stays live through the calls.
					if !owner.AddSource(req.Context(), p, uintptr(len(seed)), heapranges.Immutable, constants.OriginHttpRequestBody, "", "body") {
						b.Fatal("cannot make the body source")
					}
					reader.label = heapranges.Ranges(p, uintptr(len(seed)), nil)[0].Origin
				}
				inRequest = func() {
					records := 0
					if name == "tainted" {
						records = readAllRecords
					}
					b.ReportAllocs()
					b.ResetTimer()
					taintLoop(b, records, func() {
						reader.offset = 0
						result, err := io.ReadAll(reader)
						if err != nil || len(result) != len(data) {
							b.Fatal("read failed")
						}
						resultInt.Store(int64(len(result)))
					})
					b.StopTimer()
				}
				inRequest()
			}), "benchmark", "readall").ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/read", nil))
			if inRequest == nil {
				b.Fatal("the handler did not run")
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
// The runner leaves taint tracking off: it then compares the hooks with the gate off to the control. With
// DD_IAST_TAINT_TRACKING_ENABLED=true, the value is tainted, so each hook does its range work.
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
// The runner leaves taint tracking off: it then compares the hooks with the gate off to the control. With
// DD_IAST_TAINT_TRACKING_ENABLED=true, the value is tainted, so each hook does its range work.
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
