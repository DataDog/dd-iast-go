// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"fmt"
	"io"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// The values are longer than 32 bytes: the runtime keeps a shorter result of a conversion or of a concatenation
// on the stack when it can, and taint is not tracked there.
const (
	reportQueryValue  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUV"
	reportHeaderValue = "héllo-wörld-ünïcödé-hèadér-vàlüe-0123456789-çñß"
)

type reportID string
type reportBytes []byte

//go:noinline
func reportSubstring(v string) string { return v[2:6] }

//go:noinline
func reportBytesSubstring(v string) string { return string([]byte(v)[1:4]) }

//go:noinline
func reportConcatLoop(v string) string {
	s := "start:" + v[:10]
	for range 2 {
		s += "|" + v[:10]
	}
	return s
}

//go:noinline
func reportToBytes(s string) []byte { return []byte(s) }

//go:noinline
func reportToString(b []byte) string { return string(b) }

//go:noinline
func reportRunes(w string) string {
	runes := []rune(w)
	return string(runes)
}

//go:noinline
func reportGrow(a []byte) []byte { return append(a, '!') }

// reportGrowBuffer has the shape that the compiler lowers to a growth with a stack buffer.
//
//go:noinline
func reportGrowBuffer(a []byte) ([]byte, int) {
	for range 2 {
		a = append(a, '!')
	}
	return a, cap(a)
}

//go:noinline
func reportGenericConcat[T ~string](a T) T { return a + "!" }

//go:noinline
func reportGenericGrow[T ~[]byte](a T) T { return append(a, '!') }

//go:noinline
func reportTwoSources(v, w string) string { return "a" + v[:2] + "b" + w + "c" }

// callsFunction reports whether the machine code of fn has a direct call to the named function. The binary
// that "go test" runs has no symbol table, so "go tool objdump" cannot show its calls.
func callsFunction(fn any, name string) bool {
	entry := reflect.ValueOf(fn).Pointer()
	for pc := entry; ; {
		if f := runtime.FuncForPC(pc); f == nil || f.Entry() != entry {
			return false
		}
		code := *(*unsafe.Pointer)(unsafe.Pointer(&pc)) //nolint:gosec // The address is in the code of the function.
		var target uintptr
		switch runtime.GOARCH {
		case "arm64":
			// BL has a signed offset of 26 bits, in instructions.
			if word := *(*uint32)(code); word>>26 == 0b100101 {
				target = uintptr(int64(pc) + int64(int32(word<<6)>>6)*4) //nolint:gosec // The shifts sign-extend the offset.
			}
			pc += 4
		case "amd64":
			// CALL has a signed offset of 32 bits from the next instruction.
			if *(*byte)(code) == 0xe8 {
				target = uintptr(int64(pc) + 5 + int64(*(*int32)(unsafe.Add(code, 1)))) //nolint:gosec // The sum is an address of the code.
			}
			pc++
		default:
			return false
		}
		if f := runtime.FuncForPC(target); f != nil && f.Entry() == target && f.Name() == name {
			return true
		}
	}
}

// chunkWatcher is a reader that reports when the garbage collector frees each buffer that it filled.
type chunkWatcher struct {
	reader io.Reader
	seen   map[uintptr]bool
	freed  atomic.Int64
}

func (w *chunkWatcher) Read(p []byte) (int, error) {
	// The map keeps the address as a number, so that it does not keep the buffer alive.
	if start := unsafe.SliceData(p); start != nil && !w.seen[uintptr(unsafe.Pointer(start))] { //nolint:gosec // The address is only an identity.
		w.seen[uintptr(unsafe.Pointer(start))] = true //nolint:gosec // The address is only an identity.
		runtime.AddCleanup(start, func(freed *atomic.Int64) { freed.Add(1) }, &w.freed)
	}
	return w.reader.Read(p)
}

// alternating is a reader that gives pieces of 16 bytes: a piece of the body, then a piece of clean bytes.
type alternating struct {
	body   io.Reader
	pieces int
	done   int
	// used is the number of bytes of the current piece that the reader gave.
	used int
}

const alternatingPiece = 16

// rangeLogCap is the number of entries of heapranges.RangeLog (the length of its ranges array).
const rangeLogCap = 64

func (a *alternating) Read(p []byte) (int, error) {
	if a.done == a.pieces {
		return 0, io.EOF
	}
	n := min(len(p), alternatingPiece-a.used)
	if a.done%2 == 0 {
		if _, err := io.ReadFull(a.body, p[:n]); err != nil {
			return 0, err
		}
	} else {
		copy(p[:n], "................"[:n])
	}
	if a.used += n; a.used == alternatingPiece {
		a.done, a.used = a.done+1, 0
	}
	return n, nil
}

func TestRuntimePropagationInReport(t *testing.T) {
	if childMode(t) == "" {
		// A race build does not emit this lowering.
		if !raceDetector() && !callsFunction(reportGrowBuffer, "runtime.growsliceBuf") {
			t.Fatal("reportGrowBuffer does not call runtime.growsliceBuf")
		}
		// The evidence shows every range in full: no query of this test has more characters or more parts.
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_TRUNCATION_MAX_VALUE=4096", "DD_IAST_MAX_RANGE_COUNT=100")
		return
	}
	const v, w = reportQueryValue, reportHeaderValue
	fromQuery := func(value string) taintedPart {
		return taintedPart{value: value, origin: constants.OriginHttpRequestParameter, name: "v", source: v}
	}
	fromHeader := taintedPart{value: w, origin: constants.OriginHttpRequestHeader, name: "X-W", source: w}
	body := func(n int) string { return strings.Repeat("0123456789abcdef", n/16+1)[:n] }
	fromBody := func(value, whole string) taintedPart {
		return taintedPart{value: value, origin: constants.OriginHttpRequestBody, source: whole}
	}
	var failed problems
	const pieces = 160
	type reportCase struct {
		name string
		body string
		// build returns the value that goes in the query.
		build func(r *http.Request, v, w string) string
		text  string
		parts []taintedPart
		// check replaces the comparison of the tainted parts.
		check func(t *testing.T, span sentSpan)
	}
	readAll := func(r *http.Request, reader io.Reader, want int) []byte {
		result, err := io.ReadAll(reader)
		if err != nil || len(result) != want {
			failed.add("%s: read %d bytes: %v", r.URL.Path, len(result), err)
		}
		return result
	}
	cases := []reportCase{
		{name: "substring", build: func(_ *http.Request, v, _ string) string { return reportSubstring(v) },
			text: v[2:6], parts: []taintedPart{fromQuery(v[2:6])}},
		{name: "bytes-substring", build: func(_ *http.Request, v, _ string) string { return reportBytesSubstring(v) },
			text: v[1:4], parts: []taintedPart{fromQuery(v[1:4])}},
		{name: "concatenation-loop", build: func(_ *http.Request, v, _ string) string { return reportConcatLoop(v) },
			text: "start:" + v[:10] + "|" + v[:10] + "|" + v[:10], parts: []taintedPart{fromQuery(v[:10]), fromQuery(v[:10]), fromQuery(v[:10])}},
		{name: "conversions", build: func(_ *http.Request, v, _ string) string { return reportToString(reportToBytes(v)) },
			text: v, parts: []taintedPart{fromQuery(v)}},
		{name: "runes", build: func(_ *http.Request, _, w string) string { return reportRunes(w) },
			text: w, parts: []taintedPart{fromHeader}},
		{name: "append-heap", build: func(_ *http.Request, v, _ string) string {
			old := reportToBytes(v)
			return string(reportGrow(old[:len(old):len(old)]))
		}, text: v + "!", parts: []taintedPart{fromQuery(v)}},
		{name: "append-stack-buffer", build: func(_ *http.Request, v, _ string) string {
			grown, _ := reportGrowBuffer(reportToBytes(v)[:2:2])
			return string(grown) + "-padding-to-keep-the-result-on-the-heap"
		}, text: v[:2] + "!!-padding-to-keep-the-result-on-the-heap", parts: []taintedPart{fromQuery(v[:2])}},
		{name: "read-all-one-chunk", body: body(400), build: func(r *http.Request, _, _ string) string {
			return string(readAll(r, r.Body, 400))
		}, text: body(400), parts: []taintedPart{fromBody(body(400), body(400))}},
		{name: "read-all-chunks", body: body(2000), build: func(r *http.Request, _, _ string) string {
			watcher := &chunkWatcher{reader: r.Body, seen: map[uintptr]bool{}}
			result := readAll(r, watcher, 2000)
			// The result is a new array: every buffer that the reader filled is free after the call.
			chunks := int64(len(watcher.seen))
			if watcher.seen[uintptr(unsafe.Pointer(unsafe.SliceData(result)))] { //nolint:gosec // The address is only an identity.
				chunks--
			}
			if chunks < 2 {
				failed.add("read-all-chunks: the reader filled %d buffers that are not the result", chunks)
			}
			for deadline := time.Now().Add(10 * time.Second); watcher.freed.Load() < chunks && time.Now().Before(deadline); {
				runtime.GC()
				time.Sleep(time.Millisecond)
			}
			if freed := watcher.freed.Load(); freed < chunks {
				failed.add("read-all-chunks: %d of %d read buffers are free after the call", freed, chunks)
			}
			return string(result)
		}, text: body(2000), parts: []taintedPart{fromBody(body(2000), body(2000))}},
		{name: "read-all-alternating", body: body(pieces / 2 * alternatingPiece), build: func(r *http.Request, _, _ string) string {
			result := readAll(r, &alternating{body: r.Body, pieces: pieces}, pieces*alternatingPiece)
			ranges := heapranges.Ranges(unsafe.Pointer(unsafe.SliceData(result)), uintptr(len(result)), nil) //nolint:gosec // The result stays live through the call.
			self := heapranges.GoroutineOwner()
			// The last entry of the log replaces all the ranges that the log has no entry for.
			const exact = rangeLogCap - 1
			ok := len(ranges) == rangeLogCap
			for i, got := range ranges {
				if i < exact {
					ok = ok && int(got.Off) == i*2*alternatingPiece && got.Len == alternatingPiece && got.Flags&1 == 0 && got.Origin.Owner() == self
				} else {
					ok = ok && got.Off == exact*2*alternatingPiece && int(got.Off+got.Len) == len(result) && got.Origin.Owner() != self
				}
			}
			if !ok {
				failed.add("read-all-alternating: ranges %+v, want %d ranges of this request and one range of no request from offset %d", ranges, exact, exact*2*alternatingPiece)
			}
			return string(result)
		}, check: func(t *testing.T, span sentSpan) {
			t.Helper()
			whole := body(pieces / 2 * alternatingPiece)
			event, _ := span.event(t)
			findings := findingsOf(event, constants.VulnerabilityTypeSqlInjection)
			if len(findings) != 1 {
				t.Errorf("read-all-alternating: %d findings, want 1", len(findings))
				return
			}
			named, unnamed := 0, 0
			for _, part := range findings[0].Evidence.ValueParts {
				switch {
				case part.SourceIndex != nil && unnamed == 0:
					source := event.Sources[*part.SourceIndex]
					if want := whole[named*alternatingPiece : (named+1)*alternatingPiece]; part.Value != want || source.Origin != constants.OriginHttpRequestBody || source.Value != whole {
						t.Errorf("read-all-alternating: tainted part %d is %q of %+v, want %q of the body", named, part.Value, source, want)
					}
					named++
				case part.SourceIndex != nil:
					t.Errorf("read-all-alternating: a part after the part of no request names a source: %+v", part)
				case part.Redacted:
					unnamed++
				case unnamed == 1 && part.Value != querySuffix:
					t.Errorf("read-all-alternating: the text %q after the part of no request is not hidden", part.Value)
				}
			}
			if named != rangeLogCap-1 || unnamed != 1 {
				t.Errorf("read-all-alternating: %d parts name the body and %d parts name no source, want %d and 1", named, unnamed, rangeLogCap-1)
			}
		}},
		{name: "named-and-generic-types", build: func(_ *http.Request, v, _ string) string {
			id := reportGenericConcat(reportID(v))
			old := reportToBytes(v)
			grown := reportGenericGrow(reportBytes(old[:len(old):len(old)]))
			return string(id) + "/" + string(grown)
		}, text: v + "!/" + v + "!", parts: []taintedPart{fromQuery(v), fromQuery(v)}},
		{name: "two-sources", build: func(_ *http.Request, v, w string) string { return reportTwoSources(v, w) },
			text: "a" + v[:2] + "b" + w + "c", parts: []taintedPart{fromQuery(v[:2]), fromHeader}},
	}

	db := sourcesDB(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/case/{name}", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		for _, c := range cases {
			if c.name == r.PathValue("name") {
				runQuery(r.Context(), db, c.build(r, r.URL.Query().Get("v"), r.Header.Get("X-W")))
				return
			}
		}
		failed.add("%s: unknown case", name)
	})
	a := startAgent(t, true)
	var names []string
	for _, tr := range transports(t, mux) {
		for _, c := range cases {
			name := fmt.Sprintf("%s/%s", tr.name, c.name)
			tr.do(t, request{method: http.MethodPost, target: "/case/" + c.name + "?v=" + v, contentType: "text/plain", body: strings.NewReader(c.body),
				headers: map[string]string{"X-Case": name, "X-W": w}})
			names = append(names, name)
		}
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	for i, name := range names {
		c := cases[i%len(cases)]
		span := spanOf(t, sent, name)
		if c.check != nil {
			c.check(t, span)
			continue
		}
		checkFinding(t, name, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+c.text+querySuffix, c.parts...)
	}
}
