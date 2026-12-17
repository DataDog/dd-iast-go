// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

// switchedReader gives the bytes of the reader that it has now. A decoder that reads it keeps its buffer when
// the reader changes.
type switchedReader struct{ current io.Reader }

func (s *switchedReader) Read(p []byte) (int, error) { return s.current.Read(p) }

// TestResetReaderGetsNewOwner checks a reader that 2 requests use one after the other, while both are open.
//
// A bufio.Reader of a pool reads a part of the body of request A, then it is reset to the body of request B.
// The report of each request has only the source and the bytes of that request, and the value that request B
// reads is detected.
//
// A JSON decoder reads the documents of request A, with a part of them still in its buffer, then the documents
// of request B. No report has the source or the bytes of the other request. With the first implementation of
// encoding/json, the value that each request decodes from its own body is detected.
func TestResetReaderGetsNewOwner(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_DEDUPLICATION_ENABLED=false")
		return
	}
	db := sourcesDB(t)
	var failed problems
	d := &director{}
	// The size of each value keeps it on the heap, and out of the allocator of tiny objects.
	const cleanContent = "token=clean-0000-and-a-tail-of-clean-bytes-000000"
	// The pool has 1 reader: request B always gets the reader that request A used.
	readers := make(chan *bufio.Reader, 1)
	readers <- bufio.NewReaderSize(nil, 256)

	type resetCase struct {
		name, first, second string
		clean               bool
	}
	var cases []resetCase
	a := startAgent(t, true)
	for _, tr := range transports(t, d) {
		for _, mode := range []struct{ name, first, second string }{
			{"distinct", "token=alpha-1111-and-a-tail-of-alpha-bytes-111111", "token=bravo-2222-and-a-tail-of-bravo-bytes-222222"},
			{"partly-equal", "token=alpha-1111-and-a-tail-of-equal-bytes-111111", "token=alpha-1111-and-a-tail-of-equal-bytes-222222"},
			{"clean", "token=alpha-1111-and-a-tail-of-alpha-bytes-111111", "token=bravo-2222-and-a-tail-of-bravo-bytes-222222"},
		} {
			c := resetCase{name: tr.name + "/bufio/" + mode.name, first: mode.first, second: mode.second, clean: mode.name == "clean"}
			post := func(role, body string) request {
				return request{method: http.MethodPost, target: "/?id=parameter-of-" + role, contentType: "text/plain", body: strings.NewReader(body)}
			}
			first := d.hold(t, tr, c.name+"/a", post("a", c.first))
			second := d.hold(t, tr, c.name+"/b", post("b", c.second))
			var used, reused *bufio.Reader
			// Request A reads the first half of its body. The reader then has all the body in its buffer.
			half := make([]byte, len(c.first)/2)
			first.run(func(r *http.Request) {
				used = <-readers
				used.Reset(r.Body)
				if _, err := io.ReadFull(used, half); err != nil {
					failed.add("%s: request A: %v", c.name, err)
				}
				runQuery(r.Context(), db, string(half))
				readers <- used
			})
			second.run(func(r *http.Request) {
				reused = <-readers
				if c.clean {
					reused.Reset(&plainReader{data: []byte(cleanContent)})
				} else {
					reused.Reset(r.Body)
				}
				content := make([]byte, len(c.second))
				if _, err := io.ReadFull(reused, content); err != nil {
					failed.add("%s: request B: %v", c.name, err)
				}
				runQuery(r.Context(), db, string(content))
				readers <- reused
			})
			if used == nil || used != reused {
				t.Fatalf("%s: request B did not get the reader that request A used", c.name)
			}
			// Request A uses its bytes again after request B used the reader.
			first.run(func(r *http.Request) {
				runQuery(r.Context(), db, string(half)+"|"+r.URL.Query().Get("id"))
			})
			second.release()
			first.release()
			cases = append(cases, c)
		}
	}

	// The decoder reads 1 reader for all its life: the test changes what that reader gives.
	type document struct {
		Value string `json:"value"`
	}
	type decoderCase struct{ name, first, second string }
	var decoderCases []decoderCase
	for _, tr := range transports(t, d) {
		c := decoderCase{name: tr.name + "/decoder", first: "alpha-111111", second: "bravo-222222"}
		// The 2 documents of a request have 57 bytes: the first read of the decoder, which is of 64 bytes or more,
		// gets both. Each value has 16 bytes, the smallest size that is not in the allocator of tiny objects.
		documents := func(marker string) request {
			body := `{"value":"one-` + marker + `"} {"value":"two-` + marker + `"}`
			return request{method: http.MethodPost, target: "/", contentType: "application/json", body: strings.NewReader(body)}
		}
		source := &switchedReader{}
		decoder := json.NewDecoder(source)
		decode := func(r *http.Request, role string) string {
			var decoded document
			if err := decoder.Decode(&decoded); err != nil {
				failed.add("%s: request %s: %v", c.name, role, err)
			}
			runQuery(r.Context(), db, decoded.Value)
			return decoded.Value
		}
		first := d.hold(t, tr, c.name+"/a", documents(c.first))
		second := d.hold(t, tr, c.name+"/b", documents(c.second))
		first.run(func(r *http.Request) {
			source.current = r.Body
			if got := decode(r, "A"); got != "one-"+c.first {
				failed.add("%s: request A decoded %q", c.name, got)
			}
		})
		second.run(func(r *http.Request) {
			source.current = r.Body
			// The buffer of the decoder still has the second document of request A.
			if got := decode(r, "B"); got != "two-"+c.first {
				failed.add("%s: request B decoded %q, want the document that the decoder read ahead", c.name, got)
			}
			if got := decode(r, "B"); got != "one-"+c.second {
				failed.add("%s: request B decoded %q", c.name, got)
			}
		})
		second.release()
		first.release()
		decoderCases = append(decoderCases, c)
	}

	failed.check(t)
	sent := a.finishedSpans(t)
	// foreign fails the test when the span of a request has a byte of the marker of the other request, or a
	// source that is not its own.
	foreign := func(name string, span sentSpan, other string, own ...model.Source) {
		t.Helper()
		if bytes.Contains(span.raw, []byte(other)) {
			t.Errorf("%s: the span has data of the other request", name)
		}
		event, _ := span.event(t)
		for _, source := range event.Sources {
			known := false
			for _, wanted := range own {
				known = known || source == wanted
			}
			if !known {
				t.Errorf("%s: the report has the source %+v, want only %+v", name, source, own)
			}
		}
	}
	for _, c := range cases {
		first, second := spanOf(t, sent, c.name+"/a"), spanOf(t, sent, c.name+"/b")
		// The marker is the part of the body that only one of the 2 requests has.
		// It has letters that are not hexadecimal digits: the random identifiers of a span cannot contain it.
		firstMarker, secondMarker := c.first[len(c.first)-12:], c.second[len(c.second)-12:]
		half := c.first[:len(c.first)/2]
		body := func(value string) model.Source {
			return model.Source{Origin: constants.OriginHttpRequestBody, Value: value}
		}
		parameter := model.Source{Origin: constants.OriginHttpRequestParameter, Name: "id", Value: "parameter-of-a"}
		foreign(c.name+"/a", first, secondMarker, body(c.first), parameter)
		foreign(c.name+"/b", second, firstMarker, body(c.second))

		fromBody := taintedPart{value: half, origin: constants.OriginHttpRequestBody, source: c.first}
		event, _ := first.event(t)
		findings := findingsOf(event, constants.VulnerabilityTypeSqlInjection)
		if len(findings) != 2 {
			t.Errorf("%s: request A has %d findings, want 2: %+v", c.name, len(findings), event)
			continue
		}
		if text, parts := evidenceOf(event, findings[0]); text != queryPrefix+half+querySuffix || len(parts) != 1 || parts[0] != fromBody {
			t.Errorf("%s: first finding of request A: %q with %+v", c.name, text, parts)
		}
		fromParameter := taintedPart{value: "parameter-of-a", origin: constants.OriginHttpRequestParameter, name: "id", source: "parameter-of-a"}
		if text, parts := evidenceOf(event, findings[1]); text != queryPrefix+half+"|parameter-of-a"+querySuffix || len(parts) != 2 || parts[0] != fromBody || parts[1] != fromParameter {
			t.Errorf("%s: second finding of request A: %q with %+v", c.name, text, parts)
		}

		if c.clean {
			checkNoFinding(t, c.name+"/b", second, constants.VulnerabilityTypeSqlInjection)
			continue
		}
		checkFinding(t, c.name+"/b", second, constants.VulnerabilityTypeSqlInjection, queryPrefix+c.second+querySuffix,
			taintedPart{value: c.second, origin: constants.OriginHttpRequestBody, source: c.second})
	}
	for _, c := range decoderCases {
		// A report can have the body of its own request as a source, and no other source.
		for role, markers := range map[string][2]string{"a": {c.first, c.second}, "b": {c.second, c.first}} {
			span := spanOf(t, sent, c.name+"/"+role)
			event, _ := span.event(t)
			for _, source := range event.Sources {
				if source.Origin != constants.OriginHttpRequestBody || !strings.Contains(source.Value, markers[0]) {
					t.Errorf("%s/%s: the report has the source %+v", c.name, role, source)
				}
			}
			for _, finding := range findingsOf(event, constants.VulnerabilityTypeSqlInjection) {
				_, parts := evidenceOf(event, finding)
				for _, part := range parts {
					if strings.Contains(part.value, markers[1]) || strings.Contains(part.source, markers[1]) {
						t.Errorf("%s/%s: a finding has data of the other request: %+v", c.name, role, part)
					}
				}
			}
			if bytes.Contains(span.raw, []byte(markers[1])) {
				t.Errorf("%s/%s: the span has data of the other request", c.name, role)
			}
			if jsonV2 {
				continue
			}
			// Each request decodes 1 document of its own body: that value is detected. The document of request A
			// that request B decodes gives no finding.
			findings := findingsOf(event, constants.VulnerabilityTypeSqlInjection)
			if len(findings) != 1 {
				t.Errorf("%s/%s: %d findings, want 1: %+v", c.name, role, len(findings), event)
				continue
			}
			value := "one-" + markers[0]
			text, parts := evidenceOf(event, findings[0])
			if text != queryPrefix+value+querySuffix || len(parts) != 1 || parts[0].value != value ||
				parts[0].origin != constants.OriginHttpRequestBody || !strings.Contains(parts[0].source, markers[0]) {
				t.Errorf("%s/%s: finding %q with %+v, want the value %q from the body of the request", c.name, role, text, parts, value)
			}
		}
	}
}
