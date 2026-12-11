// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
)

const (
	hostileParameters = 10000
	// The server of go1.27 refuses a request with more than 500 header values.
	hostileHeaders = 400
	hostileStream  = 1 << 30
	hostileMemory  = 64 << 20
	// The evidence of a finding has at most this number of parts, and this number of bytes of text.
	evidenceBound = 64 << 10
)

// stream is a reader that gives a block of 1 KiB, then other bytes up to its size. It allocates no memory for
// the bytes.
type stream struct {
	remaining int64
	offset    int64
}

// streamDigits has the bytes of a stream after its first block, from an offset that is a multiple of 10.
var streamDigits = bytes.Repeat([]byte("0123456789"), 410)

func streamByte(offset int64) byte {
	if offset < 1024 {
		return "first-block-of-the-stream-"[offset%26]
	}
	return "0123456789"[offset%10]
}

func (s *stream) Read(p []byte) (int, error) {
	if s.remaining == 0 {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), s.remaining))
	i := 0
	for ; i < n && s.offset+int64(i) < 1024; i++ {
		p[i] = streamByte(s.offset + int64(i))
	}
	// A copy of many bytes is one write for the race detector: a loop over the 1 GiB of a stream is not.
	for i < n {
		i += copy(p[i:n], streamDigits[(s.offset+int64(i))%10:])
	}
	s.offset, s.remaining = s.offset+int64(n), s.remaining-int64(n)
	return n, nil
}

// checkBodyFinding checks that the span has exactly one SQL injection finding, that its tainted parts name the
// body of the request and no other source, and that the evidence is inside its bounds.
func checkBodyFinding(t *testing.T, name string, span sentSpan) {
	t.Helper()
	event, _ := span.event(t)
	findings := findingsOf(event, constants.VulnerabilityTypeSqlInjection)
	if len(findings) != 1 || findings[0].Evidence == nil {
		t.Errorf("%s: %d findings, want 1 with its evidence", name, len(findings))
		return
	}
	tainted, size := 0, 0
	for _, part := range findings[0].Evidence.ValueParts {
		size += len(part.Value) + len(part.Pattern)
		if part.SourceIndex == nil {
			continue
		}
		tainted++
		if index := *part.SourceIndex; index < 0 || index >= len(event.Sources) || event.Sources[index].Origin != constants.OriginHttpRequestBody {
			t.Errorf("%s: a tainted part does not name the body of the request: %+v", name, event.Sources)
		}
	}
	if parts := len(findings[0].Evidence.ValueParts); tainted == 0 || parts > evidenceBound || size > evidenceBound {
		t.Errorf("%s: evidence with %d tainted parts of %d parts, and %d bytes", name, tainted, parts, size)
	}
	if len(event.Sources) != 1 {
		t.Errorf("%s: %d sources, want only the body", name, len(event.Sources))
	}
}

func TestHostileInput(t *testing.T) {
	if childMode(t) == "" {
		// The stream of 1 GiB takes more time than the other tests on a slow machine.
		runChild(t, "on", fmt.Sprintf("DD_IAST_TAINT_MEMORY_LIMIT=%d", hostileMemory), childDeadlineEnv+"=15m")
		return
	}
	db := sourcesDB(t)
	var failed problems
	checkMemory := func(name string) {
		if mapped := heapranges.ReadMemoryStats().MappedBytes; mapped > hostileMemory {
			failed.add("%s: %d bytes of taint memory are mapped, which is more than the limit", name, mapped)
		}
	}
	sourceOf := func(r *http.Request, p unsafe.Pointer, n int) model.Source {
		segments := owner.Attribute(r.Context(), p, uintptr(n), nil)
		if len(segments) != 1 || !segments[0].Known || int(segments[0].Range.Len) != n {
			failed.add("%s: sources of a value: %+v", r.Header.Get("X-Case"), segments)
			return model.Source{}
		}
		return segments[0].Source
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/many", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		values := r.URL.Query()
		for key := range values {
			_ = values.Get(key)
		}
		if len(values) != hostileParameters || len(r.Header) < hostileHeaders {
			failed.add("%s: %d query parameters and %d headers", name, len(values), len(r.Header))
		}
		checkMemory(name)
	})
	const badQuery, badHeader = "ab\xffcd-query", "ef\xffgh-header"
	mux.HandleFunc("/invalid", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		value := r.URL.Query().Get("id")
		if source := sourceOf(r, unsafe.Pointer(unsafe.StringData(value)), len(value)); value != badQuery || source.Origin != constants.OriginHttpRequestParameter || source.Value != badQuery { //nolint:gosec // The string stays live through the call.
			failed.add("%s: query value %q with source %+v", name, value, source)
		}
		value = r.Header.Get("X-Bad")
		if source := sourceOf(r, unsafe.Pointer(unsafe.StringData(value)), len(value)); value != badHeader || source.Origin != constants.OriginHttpRequestHeader || source.Value != badHeader { //nolint:gosec // The string stays live through the call.
			failed.add("%s: header value %q with source %+v", name, value, source)
		}
		content, err := io.ReadAll(r.Body)
		if err != nil || len(content) == 0 {
			failed.add("%s: read %d bytes of the body: %v", name, len(content), err)
			return
		}
		source := sourceOf(r, unsafe.Pointer(unsafe.SliceData(content)), len(content)) //nolint:gosec // The slice stays live through the call.
		if want := r.Header.Get("X-Want-Bytes"); source.Origin != constants.OriginHttpRequestBody || fmt.Sprint(len(source.Value)) != want || !strings.HasPrefix(string(content), source.Value) || source.Truncated != model.TruncatedSideRight {
			failed.add("%s: body source value of %d bytes, truncated %v, want the first 250 characters (%s bytes)", name, len(source.Value), source.Truncated, want)
		}
		runQuery(r.Context(), db, value)
	})
	mux.HandleFunc("/stream", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		// The handler reads the whole body into one buffer, again and again.
		buffer := make([]byte, 32<<10)
		n, err := io.ReadAtLeast(r.Body, buffer, 1024)
		if err != nil {
			failed.add("%s: first read: %v", name, err)
			return
		}
		runQuery(r.Context(), db, string(buffer[:1024]))
		total, late := int64(n), false
		for {
			n, err := r.Body.Read(buffer)
			total += int64(n)
			// The copies of the body bytes of a request have 64 KiB: the bytes of a later read have a label that
			// the report cannot trust.
			if !late && total > 1<<20 && n >= 1024 {
				late = true
				runQuery(r.Context(), db, "late:"+string(buffer[:1024]))
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					failed.add("%s: read: %v", name, err)
				}
				break
			}
		}
		if total != hostileStream || !late {
			failed.add("%s: read %d bytes, late sink call %t", name, total, late)
		}
		checkMemory(name)
	})
	mux.HandleFunc("/quotes", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		content, err := io.ReadAll(r.Body)
		if err != nil {
			failed.add("%s: %v", name, err)
		}
		runQuery(r.Context(), db, string(content))
		checkMemory(name)
	})

	a := startAgent(t, true)
	var query []string
	for i := range hostileParameters {
		query = append(query, fmt.Sprintf("p%04d=value-%04d", i, i))
	}
	headers := map[string]string{}
	for i := range hostileHeaders {
		headers[fmt.Sprintf("X-Hostile-%04d", i)] = fmt.Sprintf("value-%04d", i)
	}
	var bodyFindings, headerFindings []string
	servers := transports(t, mux)
	for _, tr := range servers {
		name := tr.name + "/many"
		headers["X-Case"] = name
		before := telemetry.ExecutedSource.HttpRequestHeader.Load()
		tr.do(t, request{target: "/many?" + strings.Join(query, "&"), headers: headers})
		if got := telemetry.ExecutedSource.HttpRequestHeader.Load() - before; got != 1 {
			t.Errorf("%s: %d header sources counted for one request, want 1", name, got)
		}

		name = tr.name + "/quotes"
		quotes := strings.Repeat("'--/*\"#*/`", 60<<10/10)
		tr.do(t, request{method: http.MethodPost, target: "/quotes", contentType: "text/plain", body: strings.NewReader(quotes), headers: map[string]string{"X-Case": name}})
		bodyFindings = append(bodyFindings, name)
	}

	// The Go client escapes a byte that is not valid UTF-8 in a URL: a raw connection sends it as it is.
	plain := servers[0]
	for i, body := range []struct {
		text string
		want int
	}{
		{"a" + strings.Repeat("\U0001F600", 300), 1 + 249*4},
		{strings.Repeat("\xff", 300), 250},
		{strings.Repeat("a", 249) + "é" + strings.Repeat("\xffé", 100), 251},
	} {
		name := fmt.Sprintf("http1/invalid/%d", i)
		waitForTaintMemory()
		connection, err := net.DialTimeout("tcp", plain.server.Listener.Addr().String(), 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = connection.SetDeadline(time.Now().Add(30 * time.Second))
		_, err = fmt.Fprintf(connection, "POST /invalid?id=%s HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\nX-Case: %s\r\nX-Bad: %s\r\nX-Want-Bytes: %d\r\nContent-Length: %d\r\n\r\n%s",
			badQuery, name, badHeader, body.want, len(body.text), body.text)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(bufio.NewReader(connection), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = response.Body.Close()
		_ = connection.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", name, response.StatusCode)
		}
		headerFindings = append(headerFindings, name)
	}

	// The body has no length in the request: the client sends it in chunks.
	tr := plain
	tr.client = &http.Client{Transport: plain.client.Transport, Timeout: 14 * time.Minute}
	tr.do(t, request{method: http.MethodPost, target: "/stream", contentType: "application/octet-stream", body: &stream{remaining: hostileStream}, headers: map[string]string{"X-Case": "http1/stream"}})
	bodyFindings = append(bodyFindings, "http1/stream")

	failed.check(t)
	sent := a.finishedSpans(t)
	for _, name := range bodyFindings {
		checkBodyFinding(t, name, spanOf(t, sent, name))
	}
	for _, name := range headerFindings {
		event, _ := spanOf(t, sent, name).event(t)
		if findings := findingsOf(event, constants.VulnerabilityTypeSqlInjection); len(findings) != 1 || len(event.Sources) != 1 || event.Sources[0].Origin != constants.OriginHttpRequestHeader {
			t.Errorf("%s: %d findings with the sources %+v, want 1 finding with a header as its source", name, len(findings), event.Sources)
		}
	}
}
