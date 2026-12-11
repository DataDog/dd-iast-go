// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package ownertest

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	"github.com/DataDog/dd-iast-go/internal/taint/owner/internal/knobs"
)

// hostileRequest parses the text of a request as the HTTP/1 server does, so that the request has the body type
// of a server.
func hostileRequest(t *testing.T, target string, headers []string, body string) *http.Request {
	t.Helper()
	var text strings.Builder
	fmt.Fprintf(&text, "POST %s HTTP/1.1\r\nHost: example.test\r\nContent-Length: %d\r\n", target, len(body))
	for _, header := range headers {
		text.WriteString(header + "\r\n")
	}
	text.WriteString("\r\n" + body)
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(text.String())))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// waitForTaintMemory waits until the runtime has free taint memory for one more request. Each analyzed request
// takes 64 KiB for the copies of its writable bytes, and the runtime gets this memory back some time after
// the request ends. The test sends its requests faster than that, from the start of the process.
func waitForTaintMemory() {
	const needed = 256 << 10
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		stats := heapranges.ReadMemoryStats()
		used := stats.Live.Records + stats.Live.Tables + stats.Live.Queues + stats.Live.Snapshots + stats.PendingBytes +
			stats.Lost.Retirement + stats.Lost.Reclaim + stats.Lost.Table + stats.Lost.SlabTail
		if stats.MappedBytes >= used+needed {
			return
		}
	}
}

func sourceOf(t *testing.T, r *http.Request, p unsafe.Pointer, n int) model.Source {
	t.Helper()
	segments := owner.Attribute(r.Context(), p, uintptr(n), nil)
	if len(segments) != 1 || !segments[0].Known || segments[0].Range.Off != 0 || int(segments[0].Range.Len) != n {
		t.Fatalf("sources of the value: %+v", segments)
	}
	return segments[0].Source
}

func TestHostileInput(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	serve := func(r *http.Request, handler func(r *http.Request)) {
		t.Helper()
		waitForTaintMemory()
		recorder := httptest.NewRecorder()
		ran := false
		servedByTracer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			ran = true
			handler(r)
		}), nil).ServeHTTP(recorder, r)
		if !ran || recorder.Code != http.StatusOK {
			t.Fatalf("the request did not complete: handler ran %t, status %d", ran, recorder.Code)
		}
	}
	headerSources := func() uint64 { return telemetry.ExecutedSource.HttpRequestHeader.Load() }
	checkUsage := func(name string) {
		t.Helper()
		if records, arena := knobs.Usage(); records > 256 || arena > 64<<10 {
			t.Errorf("%s: the request uses %d source records and %d bytes for their text, want 256 and 64 KiB or less", name, records, arena)
		}
	}

	// The number of query parameters is the limit of net/url. The raw query is longer than a source value can
	// be, so it gets no label.
	const parameters, headers = 10000, 1000
	var query, headerLines []string
	for i := range parameters {
		query = append(query, fmt.Sprintf("p%04d=value-%04d", i, i))
	}
	for i := range headers {
		headerLines = append(headerLines, fmt.Sprintf("X-Hostile-%04d: value-%04d", i, i))
	}
	before := headerSources()
	serve(hostileRequest(t, "/?"+strings.Join(query, "&"), headerLines, ""), func(r *http.Request) {
		values := r.URL.Query()
		if len(values) != parameters || len(r.Header) < headers {
			t.Errorf("many values: %d query parameters and %d headers", len(values), len(r.Header))
		}
		for key := range values {
			if value := values.Get(key); heapranges.Any(unsafe.Pointer(unsafe.StringData(value)), uintptr(len(value))) { //nolint:gosec // The string stays live through the call.
				t.Errorf("many values: the parameter %s of a query that is too long has a label", key)
				break
			}
		}
		checkUsage("many values")
	})
	if got := headerSources() - before; got != 1 {
		t.Errorf("many values: %d header sources counted for one request, want 1", got)
	}

	// A query and a form body that are short enough get a label, and each parameter that the handler reads
	// wants a source record: the request reaches the limit of records.
	var form []string
	for i := range 3000 {
		form = append(form, fmt.Sprintf("f%04d=value-%04d", i, i))
	}
	full := telemetry.TaintDropped[telemetry.RegistryFull].Load()
	serve(hostileRequest(t, "/?"+strings.Join(query[:3000], "&"), []string{"Content-Type: application/x-www-form-urlencoded"}, strings.Join(form, "&")), func(r *http.Request) {
		values := r.URL.Query()
		for key := range values {
			_ = values.Get(key)
		}
		if err := r.ParseForm(); err != nil || len(r.PostForm) != len(form) {
			t.Errorf("many parameters: %d form parameters: %v", len(r.PostForm), err)
		}
		for key := range r.PostForm {
			_ = r.PostFormValue(key)
		}
		checkUsage("many parameters")
	})
	if telemetry.TaintDropped[telemetry.RegistryFull].Load() == full {
		t.Error("many parameters: the request did not reach the limit of source records")
	}

	// Text that is not valid UTF-8 is request data like any other text.
	const badQuery, badHeader = "ab\xffcd-query", "ef\xffgh-header"
	for _, body := range []struct{ name, text, want string }{
		// The record keeps 1 000 bytes: they end inside a character, which the report does not show.
		{"long characters", "a" + strings.Repeat("\U0001F600", 300), "a" + strings.Repeat("\U0001F600", 249)},
		// A byte that is not valid UTF-8 counts as one character.
		{"invalid bytes", strings.Repeat("\xff", 300), strings.Repeat("\xff", 250)},
		{"character at the limit", strings.Repeat("a", 249) + "é" + strings.Repeat("\xffé", 100), strings.Repeat("a", 249) + "é"},
	} {
		serve(hostileRequest(t, "/?id="+badQuery, []string{"X-Bad: " + badHeader}, body.text), func(r *http.Request) {
			value := r.URL.Query().Get("id")
			if source := sourceOf(t, r, unsafe.Pointer(unsafe.StringData(value)), len(value)); value != badQuery || source.Origin != constants.OriginHttpRequestParameter || source.Value != badQuery { //nolint:gosec // The string stays live through the call.
				t.Errorf("%s: query value %q with source %+v", body.name, value, source)
			}
			value = r.Header.Get("X-Bad")
			if source := sourceOf(t, r, unsafe.Pointer(unsafe.StringData(value)), len(value)); value != badHeader || source.Origin != constants.OriginHttpRequestHeader || source.Value != badHeader { //nolint:gosec // The string stays live through the call.
				t.Errorf("%s: header value %q with source %+v", body.name, value, source)
			}
			content, err := io.ReadAll(r.Body)
			if err != nil || string(content) != body.text {
				t.Fatalf("%s: read %d bytes of the body: %v", body.name, len(content), err)
			}
			source := sourceOf(t, r, unsafe.Pointer(unsafe.SliceData(content)), len(content)) //nolint:gosec // The slice stays live through the call.
			if source.Origin != constants.OriginHttpRequestBody || source.Value != body.want || source.Truncated != model.TruncatedSideRight {
				t.Errorf("%s: body source value of %d bytes, truncated %v, want the first 250 characters (%d bytes)", body.name, len(source.Value), source.Truncated, len(body.want))
			}
			checkUsage(body.name)
		})
	}
}
