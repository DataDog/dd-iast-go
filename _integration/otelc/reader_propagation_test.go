// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

// plainReader is a reader of the application: it copies its bytes with no hook.
type plainReader struct{ data []byte }

func (p *plainReader) Read(b []byte) (int, error) {
	if len(p.data) == 0 {
		return 0, io.EOF
	}
	n := copy(b, p.data)
	p.data = p.data[n:]
	return n, nil
}

// TestReaderPropagationInReport checks that a query with bytes that a handler reads from the request body
// through a reader of the standard library gives a finding with the exact tainted part, and the body as its
// source. Each case runs a second time with the same bytes from a reader that has no request data: that query
// gives no finding.
func TestReaderPropagationInReport(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_TRUNCATION_MAX_VALUE=4096", "DD_IAST_MAX_RANGE_COUNT=100")
		return
	}
	const (
		first  = "first-line-of-the-body-0123456789"
		second = "second-line-of-the-body-abcdefghijk"
		body   = first + "\n" + second + "\n"
		prefix = "clean-prefix-"
	)
	var failed problems
	// full reads exactly the n first bytes of p.
	full := func(r *http.Request, reader io.Reader, p []byte) []byte {
		if n, err := io.ReadFull(reader, p); err != nil {
			failed.add("%s: read %d bytes of %d: %v", r.Header.Get("X-Case"), n, len(p), err)
		}
		return p
	}
	line := func(r *http.Request, read func() ([]byte, error)) []byte {
		result, err := read()
		if err != nil {
			failed.add("%s: read of a line: %v", r.Header.Get("X-Case"), err)
		}
		return bytes.TrimSuffix(result, []byte("\n"))
	}
	all := func(r *http.Request, reader io.Reader) []byte {
		result, err := io.ReadAll(reader)
		if err != nil || len(result) == 0 {
			failed.add("%s: read %d bytes: %v", r.Header.Get("X-Case"), len(result), err)
		}
		return result
	}
	cases := []struct {
		name string
		// build returns the bytes that go in the query. source gives the bytes of the body.
		build func(r *http.Request, source io.Reader) []byte
		text  string
		// tainted is the part of text that comes from the body, when it is not all of it.
		tainted string
	}{
		{name: "bufio-read-small-destination", text: body[:20], build: func(r *http.Request, source io.Reader) []byte {
			return full(r, bufio.NewReader(source), make([]byte, 20))
		}},
		{name: "bufio-read-large-destination", text: body[:40], build: func(r *http.Request, source io.Reader) []byte {
			return full(r, bufio.NewReaderSize(source, 16), make([]byte, 40))
		}},
		{name: "bufio-read-bytes", text: first, build: func(r *http.Request, source io.Reader) []byte {
			reader := bufio.NewReader(source)
			return line(r, func() ([]byte, error) { return reader.ReadBytes('\n') })
		}},
		{name: "bufio-read-bytes-after-a-move-of-unread-bytes", text: second, build: func(r *http.Request, source io.Reader) []byte {
			reader := bufio.NewReaderSize(source, 48)
			line(r, func() ([]byte, error) { return reader.ReadBytes('\n') })
			return line(r, func() ([]byte, error) { return reader.ReadBytes('\n') })
		}},
		{name: "bufio-read-line", text: second, build: func(r *http.Request, source io.Reader) []byte {
			reader := bufio.NewReader(source)
			read := func() ([]byte, error) {
				result, _, err := reader.ReadLine()
				return result, err
			}
			line(r, read)
			return line(r, read)
		}},
		{name: "bufio-peek", text: body[:24], build: func(r *http.Request, source io.Reader) []byte {
			reader := bufio.NewReader(source)
			return line(r, func() ([]byte, error) { return reader.Peek(24) })
		}},
		{name: "bufio-body-larger-than-the-buffer", text: body[:63], build: func(r *http.Request, source io.Reader) []byte {
			// Each read is smaller than the buffer: the reader fills its buffer 4 times, and copies from it.
			reader := bufio.NewReaderSize(source, 16)
			result := make([]byte, 63)
			for at := 0; at < len(result); at += 7 {
				full(r, reader, result[at:at+7])
			}
			return result
		}},
		{name: "bytes-reader-read", text: body[:30], build: func(r *http.Request, source io.Reader) []byte {
			return full(r, bytes.NewReader(all(r, source)), make([]byte, 30))
		}},
		{name: "bytes-reader-read-at", text: second[:20], build: func(r *http.Request, source io.Reader) []byte {
			result := make([]byte, 20)
			if n, err := bytes.NewReader(all(r, source)).ReadAt(result, int64(len(first)+1)); n != len(result) || err != nil {
				failed.add("%s: read %d bytes: %v", r.Header.Get("X-Case"), n, err)
			}
			return result
		}},
		{name: "strings-reader-read", text: body[:30], build: func(r *http.Request, source io.Reader) []byte {
			return full(r, strings.NewReader(string(all(r, source))), make([]byte, 30))
		}},
		{name: "strings-reader-read-at", text: second[:20], build: func(r *http.Request, source io.Reader) []byte {
			result := make([]byte, 20)
			if n, err := strings.NewReader(string(all(r, source))).ReadAt(result, int64(len(first)+1)); n != len(result) || err != nil {
				failed.add("%s: read %d bytes: %v", r.Header.Get("X-Case"), n, err)
			}
			return result
		}},
		{name: "max-bytes-reader", text: body[:20], build: func(r *http.Request, source io.Reader) []byte {
			return full(r, bufio.NewReaderSize(http.MaxBytesReader(nil, io.NopCloser(source), 1<<20), 32), make([]byte, 20))
		}},
		{name: "tee-reader", text: body[:20], build: func(r *http.Request, source io.Reader) []byte {
			return full(r, bufio.NewReaderSize(io.TeeReader(source, io.Discard), 32), make([]byte, 20))
		}},
		{name: "multi-reader", text: prefix + body[:17], tainted: body[:17], build: func(r *http.Request, source io.Reader) []byte {
			return full(r, bufio.NewReaderSize(io.MultiReader(strings.NewReader(prefix), source), 32), make([]byte, len(prefix)+17))
		}},
		{name: "limit-reader", text: body[:25], build: func(r *http.Request, source io.Reader) []byte {
			return all(r, bufio.NewReaderSize(io.LimitReader(source, 25), 32))
		}},
		{name: "read-full", text: body[:50], build: func(r *http.Request, source io.Reader) []byte {
			return full(r, bufio.NewReaderSize(source, 32), make([]byte, 50))
		}},
	}
	db := sourcesDB(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/case/{name}", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		for _, c := range cases {
			if c.name != r.PathValue("name") {
				continue
			}
			source := io.Reader(r.Body)
			if r.URL.Query().Get("clean") != "" {
				source = &plainReader{data: []byte(body)}
			}
			value := c.build(r, source)
			// The report gives the bytes of the body that the handler read: the handler reads all of them.
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				failed.add("%s: %v", name, err)
			}
			runQuery(r.Context(), db, string(value))
			return
		}
		failed.add("%s: unknown case", name)
	})
	a := startAgent(t, true)
	var names []string
	for _, tr := range transports(t, mux) {
		for _, c := range cases {
			for _, clean := range []string{"", "1"} {
				name := fmt.Sprintf("%s/%s/clean=%s", tr.name, c.name, clean)
				tr.do(t, request{method: http.MethodPost, target: "/case/" + c.name + "?clean=" + clean, contentType: "text/plain",
					body: strings.NewReader(body), headers: map[string]string{"X-Case": name}})
				names = append(names, name)
			}
		}
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	for i, name := range names {
		c := cases[i/2%len(cases)]
		span := spanOf(t, sent, name)
		if i%2 == 1 {
			checkNoFinding(t, name, span, constants.VulnerabilityTypeSqlInjection)
			continue
		}
		tainted := c.text
		if c.tainted != "" {
			tainted = c.tainted
		}
		checkFinding(t, name, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+c.text+querySuffix,
			taintedPart{value: tainted, origin: constants.OriginHttpRequestBody, source: body})
	}
}
