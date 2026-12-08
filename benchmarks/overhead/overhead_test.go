// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package overhead_test

import (
	"context"
	"crypto/des"  //nolint:gosec // Intentionally weak: this benchmarks the IAST sink.
	"crypto/md5"  //nolint:gosec // Intentionally weak: this benchmarks the IAST sink.
	"crypto/sha1" //nolint:gosec // Intentionally weak: this benchmarks the IAST sink.
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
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

func BenchmarkRuntimeLowerings(b *testing.B) {
	data := make([]byte, 64)
	runes := make([]rune, 64)
	for i := range data {
		data[i], runes[i] = 'a', 'a'
	}
	s := string(data)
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
			b.ReportAllocs()
			for b.Loop() {
				op.fn()
			}
		})
	}
	resultInt.Store(int64(loweringCapacity))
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
			if i == 1 && !heapranges.Enabled() {
				b.Skip("requires woven heap tracking")
			}
			smallBenchmarkSources[i] = make([]byte, 8)
			data := smallBenchmarkSources[i]
			copy(data, "abcdefgh")
			p := unsafe.Pointer(unsafe.SliceData(data)) //nolint:gosec // The source stays live for the benchmark.
			if i == 1 && (!heapranges.Set(p, uintptr(len(data)), 1, heapranges.Immutable) || !heapranges.Any(p, uintptr(len(data)))) {
				b.Fatal("could not taint source")
			}
			value := unsafe.String(unsafe.SliceData(data), len(data)) //nolint:gosec // The source stays live for the benchmark.
			b.ReportAllocs()
			var result byte
			for b.Loop() {
				result = smallStringBytes(value)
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
