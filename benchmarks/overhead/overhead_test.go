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
	"strings"
	"sync/atomic"
	"testing"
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
	if tainted {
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
			drops := taintDrops()
			b.ReportAllocs()
			for b.Loop() {
				op.fn()
			}
			if tainted {
				reportTaintDrops(b, drops)
			}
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
			drops := taintDrops()
			b.ReportAllocs()
			var result byte
			for b.Loop() {
				result = smallStringBytes(value)
			}
			if i == 1 {
				reportTaintDrops(b, drops)
			}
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
	for b.Loop() {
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
	}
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

func taintDrops() uint64 {
	var total uint64
	for i := range telemetry.TaintDropped {
		total += telemetry.TaintDropped[i].Load()
	}
	return total
}

// reportTaintDrops adds the number of dropped taint operations for each iteration to the result, when taint
// tracking is on. A benchmark sends requests faster than the runtime gets taint memory back, so a part of the
// iterations run with no label.
func reportTaintDrops(b *testing.B, before uint64) {
	if heapranges.Enabled() {
		b.ReportMetric(float64(taintDrops()-before)/float64(b.N), "taint-drops/op")
	}
}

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
	}{{"clean", mux}, {"tainted", httptrace.WrapHandler(mux, "benchmark", "sources")}} {
		handler := workload.handler
		b.Run(workload.name, func(b *testing.B) {
			mt := mocktracer.Start()
			b.Cleanup(mt.Stop)
			reader := strings.NewReader(sourcesRequest)
			buffered := bufio.NewReader(reader)
			drops := taintDrops()
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				reader.Reset(sourcesRequest)
				buffered.Reset(reader)
				req, err := http.ReadRequest(buffered)
				if err != nil {
					b.Fatal(err)
				}
				handler.ServeHTTP(httptest.NewRecorder(), req)
				mt.Reset()
			}
			reportTaintDrops(b, drops)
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
					drops := taintDrops()
					b.ReportAllocs()
					b.ResetTimer()
					for b.Loop() {
						reader.offset = 0
						result, err := io.ReadAll(reader)
						if err != nil || len(result) != len(data) {
							b.Fatal("read failed")
						}
						resultInt.Store(int64(len(result)))
					}
					b.StopTimer()
					reportTaintDrops(b, drops)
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
			drops := taintDrops()
			b.ReportAllocs()
			for b.Loop() {
				resultInt.Store(int64(len(shape.format())))
			}
			reportTaintDrops(b, drops)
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
			drops := taintDrops()
			b.ReportAllocs()
			for b.Loop() {
				resultInt.Store(int64(shape.call()))
			}
			reportTaintDrops(b, drops)
		})
	}
}
