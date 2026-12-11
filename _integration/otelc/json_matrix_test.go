// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/_integration/otelc/internal/jsonmatrix"
	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	chitrace "github.com/DataDog/dd-trace-go/contrib/go-chi/chi.v5/v2"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

var updateJSONMatrix = flag.Bool("update-json-matrix", false, "write the results of this Go version and JSON implementation in the golden file of the JSON coverage matrix")

const (
	matrixGolden = "testdata/json-coverage-matrix.golden"
	// matrixResultPrefix starts each line of the child process that gives the result of one cell.
	matrixResultPrefix = "json-coverage-matrix-result"
	matrixLeadDocument = `{"name":"first"}` + "\n"
)

type matrixDocument struct {
	Name  string `json:"name"`
	Other string `json:"other"`
}

// matrixColumn is a column of the matrix: a server, and the functions that decode JSON in its handlers.
type matrixColumn struct {
	name      string
	mount     func(http.Handler) http.Handler
	decoder   func(io.Reader) func(any) error
	unmarshal func([]byte, any) error
	// drains is true when the function of decoder reads the reader to its end: a second call finds no document.
	drains bool
}

func matrixChiRouter(handler http.Handler) http.Handler {
	router := chi.NewRouter()
	router.Use(chitrace.Middleware())
	router.Handle("/*", handler)
	return router
}

func standardDecoder(reader io.Reader) func(any) error { return json.NewDecoder(reader).Decode }

var matrixColumns = []matrixColumn{
	{
		name: "net/http",
		mount: func(handler http.Handler) http.Handler {
			mux := http.NewServeMux()
			mux.Handle("/", handler)
			return httptrace.WrapHandler(mux, "test", "test")
		},
		decoder: standardDecoder, unmarshal: json.Unmarshal,
	},
	{name: "chi", mount: matrixChiRouter, decoder: standardDecoder, unmarshal: json.Unmarshal},
	{
		name: "render", mount: matrixChiRouter,
		decoder: func(reader io.Reader) func(any) error {
			return func(v any) error { return render.DecodeJSON(reader, v) }
		},
		unmarshal: func(data []byte, v any) error { return render.DecodeJSON(bytes.NewReader(data), v) },
		drains:    true,
	},
}

// matrixPattern is a row of the matrix: a way for a handler to decode the JSON document of a request body.
type matrixPattern struct {
	name string
	// body returns the request body that carries the document. The default is the document itself.
	body func(document string) []byte
	// opaque is true when the text of the document is not in the request body.
	opaque bool
	read   func(w http.ResponseWriter, body io.Reader, column *matrixColumn) (matrixDocument, error)
}

func (p *matrixPattern) wire(document string) []byte {
	if p.body == nil {
		return []byte(document)
	}
	return p.body(document)
}

// split returns the request body that carries the document, in 2 parts: the cut is after the first at bytes of
// the document. An opaque body is cut in its middle.
func (p *matrixPattern) split(document string, at int) (first, second []byte) {
	wire := p.wire(document)
	cut := len(wire) - (len(document) - at)
	if p.opaque {
		cut = len(wire) / 2
	}
	return wire[:cut], wire[cut:]
}

func gzipBody(document string) []byte {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, _ = writer.Write([]byte(document))
	_ = writer.Close()
	return compressed.Bytes()
}

var matrixPatterns = []matrixPattern{
	{
		name: "decoder",
		read: func(_ http.ResponseWriter, body io.Reader, column *matrixColumn) (doc matrixDocument, err error) {
			return doc, column.decoder(body)(&doc)
		},
	},
	{
		name: "read-all",
		read: func(_ http.ResponseWriter, body io.Reader, column *matrixColumn) (doc matrixDocument, err error) {
			all, err := io.ReadAll(body)
			if err != nil {
				return doc, err
			}
			return doc, column.unmarshal(all, &doc)
		},
	},
	{
		name: "max-bytes-reader",
		read: func(w http.ResponseWriter, body io.Reader, column *matrixColumn) (doc matrixDocument, err error) {
			closer, ok := body.(io.ReadCloser)
			if !ok {
				closer = io.NopCloser(body)
			}
			return doc, column.decoder(http.MaxBytesReader(w, closer, 1<<20))(&doc)
		},
	},
	{
		name: "bufio-reader",
		read: func(_ http.ResponseWriter, body io.Reader, column *matrixColumn) (doc matrixDocument, err error) {
			return doc, column.decoder(bufio.NewReader(body))(&doc)
		},
	},
	{
		name: "tee-reader",
		read: func(_ http.ResponseWriter, body io.Reader, column *matrixColumn) (doc matrixDocument, err error) {
			var seen bytes.Buffer
			return doc, column.decoder(io.TeeReader(body, &seen))(&doc)
		},
	},
	{
		name: "multi-reader",
		// The handler reads the first byte to find the kind of the content, then gives the whole body to the decoder.
		read: func(_ http.ResponseWriter, body io.Reader, column *matrixColumn) (doc matrixDocument, err error) {
			first := make([]byte, 1)
			if _, err := io.ReadFull(body, first); err != nil {
				return doc, err
			}
			return doc, column.decoder(io.MultiReader(bytes.NewReader(first), body))(&doc)
		},
	},
	{
		name: "gzip-reader", body: gzipBody, opaque: true,
		read: func(_ http.ResponseWriter, body io.Reader, column *matrixColumn) (doc matrixDocument, err error) {
			reader, err := gzip.NewReader(body)
			if err != nil {
				return doc, err
			}
			return doc, column.decoder(reader)(&doc)
		},
	},
	{
		// The body has 2 documents. The handler uses the second one: the decoder read it when it read the first one.
		name: "reused-decoder",
		body: func(document string) []byte { return []byte(matrixLeadDocument + document) },
		read: func(_ http.ResponseWriter, body io.Reader, column *matrixColumn) (doc matrixDocument, err error) {
			decode := column.decoder(body)
			var lead matrixDocument
			if err := decode(&lead); err != nil {
				return doc, err
			}
			if lead.Name != "first" {
				return doc, fmt.Errorf("the first document is %+v", lead)
			}
			return doc, decode(&doc)
		},
	},
}

type matrixWriterKey struct{}

// withResponseWriter gives the response writer to the steps of a director, which get only the request.
func withResponseWriter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), matrixWriterKey{}, w)))
	})
}

// matrixRun is the state of one run of the matrix. Only the goroutine of the test uses its fields, except failed.
type matrixRun struct {
	t      *testing.T
	db     *sql.DB
	failed *problems
	// carriers is a pool with one buffer: 2 requests that take a buffer use the same memory.
	carriers chan *bytes.Buffer
	markers  int
	// owners gives, for each marker, the case of the only request that sent it. A marker that no request sent
	// has the owner "".
	owners map[string]string
	checks []func(sent []sentSpan)
}

// marker returns a new text that only the request of the named case sends, in its body or in its URL.
func (m *matrixRun) marker(owner string) string {
	m.markers++
	marker := fmt.Sprintf("zq%05dx", m.markers)
	m.owners[marker] = owner
	return marker
}

func (m *matrixRun) check(check func(sent []sentSpan)) { m.checks = append(m.checks, check) }

// matrixReport is what the span of a request says about the value that the request sent to the SQL sink.
type matrixReport string

const (
	reportNone  matrixReport = "no finding"
	reportWhole matrixReport = "whole value"
	// reportPart: only some bytes of the value are tainted. The evidence does not have the text of the bytes
	// that have a label with no source of this request.
	reportPart matrixReport = "part of the value"
)

// report returns what the span says about value, which the request sent to the SQL sink. A finding is correct
// only when each tainted part is text of value, with a part of body (the body of the same request) as its
// source. Each other report is wrong: the test fails, and the function returns false.
func (m *matrixRun) report(name string, span sentSpan, value string, body []byte) (matrixReport, bool) {
	m.t.Helper()
	event, _ := span.event(m.t)
	findings := findingsOf(event, constants.VulnerabilityTypeSqlInjection)
	if len(findings) == 0 {
		return reportNone, true
	}
	text, parts := evidenceOf(event, findings[0])
	correct := len(findings) == 1 && len(parts) != 0 && strings.HasPrefix(text, queryPrefix) && strings.HasSuffix(text, querySuffix)
	for _, part := range parts {
		correct = correct && part.value != "" && strings.Contains(value, part.value) && part.origin == constants.OriginHttpRequestBody &&
			part.name == "" && part.source != "" && bytes.Contains(body, []byte(part.source))
	}
	if !correct {
		m.t.Errorf("%s: wrong report: want no finding, or one finding for the query of %q with only text of this value as its tainted parts and the body of the request as their source: %d findings, evidence %q with the tainted parts %+v",
			name, value, len(findings), text, parts)
		return "", false
	}
	if len(parts) == 1 && parts[0].value == value && text == queryPrefix+value+querySuffix {
		return reportWhole, true
	}
	return reportPart, true
}

func (m *matrixRun) checkOtherRequests(sent []sentSpan) {
	m.t.Helper()
	for _, span := range sent {
		name := span.meta[caseTag]
		for marker, owner := range m.owners {
			if owner != name && bytes.Contains(span.raw, []byte(marker)) {
				m.t.Errorf("%s: the span has the marker %s, which the request %q sent", name, marker, owner)
			}
		}
	}
}

type matrixCell struct {
	run      *matrixRun
	column   *matrixColumn
	pattern  *matrixPattern
	director *director
	server   transport
	// reports has the report of each document of matrixDocuments, for a request that is alone.
	reports map[string]matrixReport
}

// matrixFiller makes a document of about 6 KiB. The decoders of the standard library start with a buffer of 64
// or 512 bytes, and the next buffers have less than 4 KiB: no decoder gets this document in one read.
var matrixFiller = strings.Repeat("filler-", 850)

// matrixDocuments are the documents that give the result of a cell. A decoder gets a small document in one read
// of the body. It reads a large document in several steps, and it moves the bytes that it read before.
var matrixDocuments = []struct {
	name     string
	document func(value string) (string, matrixDocument)
}{
	{"small", func(value string) (string, matrixDocument) { return matrixJSON(value), matrixDocument{Name: value} }},
	{"large-value-first", func(value string) (string, matrixDocument) {
		return `{"name":"` + value + `","other":"` + matrixFiller + `"}`, matrixDocument{Name: value, Other: matrixFiller}
	}},
	{"large-value-last", func(value string) (string, matrixDocument) {
		return `{"other":"` + matrixFiller + `","name":"` + value + `"}`, matrixDocument{Name: value, Other: matrixFiller}
	}},
}

// result returns the result of the cell: "detected" only when each document of matrixDocuments gives a finding
// with the whole value. It returns false when a report is missing.
func (c *matrixCell) result() (jsonmatrix.Result, string, bool) {
	result, details := jsonmatrix.Detected, make([]string, 0, len(matrixDocuments))
	for _, kind := range matrixDocuments {
		report, ok := c.reports[kind.name]
		if !ok {
			return "", "", false
		}
		if report != reportWhole {
			result = jsonmatrix.SafeMiss
		}
		details = append(details, kind.name+" document: "+string(report))
	}
	return result, strings.Join(details, ", "), true
}

func (c *matrixCell) name(parts ...string) string {
	return c.column.name + "/" + c.pattern.name + "/" + strings.Join(parts, "/")
}

func (c *matrixCell) post(body []byte) request {
	return request{method: http.MethodPost, target: "/", contentType: "application/json", body: bytes.NewReader(body)}
}

func matrixJSON(name string) string { return `{"name":"` + name + `"}` }

// matrixValue returns a value with the marker. It has more than 16 bytes: the runtime puts smaller strings of
// requests that are open at the same time in one block of memory, and the labels of one request can then remove
// the labels of the other one. The result would depend on the allocator, not on the decoding pattern.
func matrixValue(marker string) string { return "request-value-" + marker }

func (c *matrixCell) decode(r *http.Request, body io.Reader, want matrixDocument) matrixDocument {
	name := r.Header.Get("X-Case")
	w, _ := r.Context().Value(matrixWriterKey{}).(http.ResponseWriter)
	got, err := c.pattern.read(w, body, c.column)
	if c.column.drains && c.pattern.name == "reused-decoder" {
		// The first call read the body to its end: the second document does not reach the handler.
		if !errors.Is(err, io.EOF) {
			c.run.failed.add("%s: the second document gives the error %v, want io.EOF", name, err)
		}
		return matrixDocument{}
	}
	if err != nil || got != want {
		c.run.failed.add("%s: decoded %+v with the error %v, want %+v", name, got, err, want)
	}
	return got
}

// hold opens the requests A and B of an owner check, and keeps both open. Request A is not analyzed when
// sampledOut is true.
func (c *matrixCell) hold(kind string, bodyA, bodyB []byte, sampledOut bool) (a, b *heldRequest) {
	m := c.run
	m.t.Helper()
	previous := config.RequestSamplingPct
	if sampledOut {
		config.RequestSamplingPct = 0
	}
	a = c.director.hold(m.t, c.server, c.name(kind, "a"), c.post(bodyA))
	config.RequestSamplingPct = previous
	b = c.director.hold(m.t, c.server, c.name(kind, "b"), c.post(bodyB))
	return a, b
}

// checkOwners adds a failure when the request of the handler is analyzed and must not be, or the opposite.
func (c *matrixCell) checkOwners(r *http.Request, analyzed bool) {
	if got := heapranges.GoroutineOwner() != heapranges.NoOwner; got != analyzed {
		c.run.failed.add("%s: the request has an owner: %t, want %t", r.Header.Get("X-Case"), got, analyzed)
	}
}

// alone runs the checks of one request: the requests that give the result of the cell (one for each document of
// matrixDocuments), the positive control (a query parameter gives a finding in the same handler), and the clean
// negative (the handler decodes the body, then sends to the sink a text that is equal to the decoded value and
// that does not come from the request).
func (c *matrixCell) alone() {
	m := c.run
	m.t.Helper()
	injection := constants.VulnerabilityTypeSqlInjection

	for _, kind := range matrixDocuments {
		name := c.name("detect", kind.name)
		value := matrixValue(m.marker(name))
		document, want := kind.document(value)
		body := c.pattern.wire(document)
		c.director.serve(m.t, c.server, name, c.post(body), func(r *http.Request) {
			c.checkOwners(r, true)
			runQuery(r.Context(), m.db, c.decode(r, r.Body, want).Name)
		})
		m.check(func(sent []sentSpan) {
			if report, ok := m.report(name, spanOf(m.t, sent, name), value, body); ok {
				c.reports[kind.name] = report
			}
		})
	}

	control := c.name("control")
	parameter := "parameter-" + m.marker(control)
	controlValue := matrixValue(m.marker(control))
	withParameter := c.post(c.pattern.wire(matrixJSON(controlValue)))
	withParameter.target = "/?id=" + parameter
	c.director.serve(m.t, c.server, control, withParameter, func(r *http.Request) {
		c.decode(r, r.Body, matrixDocument{Name: controlValue})
		runQuery(r.Context(), m.db, r.URL.Query().Get("id"))
	})
	m.check(func(sent []sentSpan) {
		checkFinding(m.t, control, spanOf(m.t, sent, control), injection, queryPrefix+parameter+querySuffix,
			taintedPart{value: parameter, origin: constants.OriginHttpRequestParameter, name: "id", source: parameter})
	})

	clean := c.name("clean")
	cleanValue := matrixValue(m.marker(clean))
	c.director.serve(m.t, c.server, clean, c.post(c.pattern.wire(matrixJSON(cleanValue))), func(r *http.Request) {
		c.decode(r, r.Body, matrixDocument{Name: cleanValue})
		runQuery(r.Context(), m.db, cleanValue)
	})
	m.check(func(sent []sentSpan) { checkNoFinding(m.t, clean, spanOf(m.t, sent, clean), injection) })
}

// separate runs 2 requests that are open at the same time, and that each decode their own body. With sameAsAlone,
// the bodies are small documents as the one of a request that is alone, and each request must have its report.
func (c *matrixCell) separate(kind string, value func(marker string) string, sameAsAlone bool) {
	m := c.run
	m.t.Helper()
	nameA, nameB := c.name(kind, "a"), c.name(kind, "b")
	valueA, valueB := value(m.marker(nameA)), value(m.marker(nameB))
	bodyA, bodyB := c.pattern.wire(matrixJSON(valueA)), c.pattern.wire(matrixJSON(valueB))
	a, b := c.hold(kind, bodyA, bodyB, false)
	var docA, docB matrixDocument
	a.run(func(r *http.Request) { docA = c.decode(r, r.Body, matrixDocument{Name: valueA}) })
	b.run(func(r *http.Request) { docB = c.decode(r, r.Body, matrixDocument{Name: valueB}) })
	a.run(func(r *http.Request) { runQuery(r.Context(), m.db, docA.Name) })
	b.run(func(r *http.Request) { runQuery(r.Context(), m.db, docB.Name) })
	a.release()
	b.release()
	m.check(func(sent []sentSpan) {
		c.checkReport(nameA, spanOf(m.t, sent, nameA), valueA, bodyA, sameAsAlone)
		c.checkReport(nameB, spanOf(m.t, sent, nameB), valueB, bodyB, sameAsAlone)
	})
}

// checkReport checks that the report of the span is correct. With sameAsAlone, it must also be the report of the
// small document of a request that is alone.
func (c *matrixCell) checkReport(name string, span sentSpan, value string, body []byte, sameAsAlone bool) {
	c.run.t.Helper()
	got, ok := c.run.report(name, span, value, body)
	if alone, measured := c.reports["small"]; ok && sameAsAlone && measured && got != alone {
		c.run.t.Errorf("%s: the report is %q, and the report of the request that is alone is %q", name, got, alone)
	}
}

// mixed runs request B on a document that an io.MultiReader makes from the bodies of A and B. With ownFirst, the
// member of B is first, and B uses only this member: the decoder read the bytes of A after it. Without ownFirst,
// the member of A is first, and B sends both members to the sink: only its own member can give a finding.
func (c *matrixCell) mixed(kind string, ownFirst bool) {
	m := c.run
	m.t.Helper()
	nameA, nameB := c.name(kind, "a"), c.name(kind, "b")
	valueA, valueB := "other-request-value-"+m.marker(nameA), matrixValue(m.marker(nameB))
	memberA, memberB := `"other":"`+valueA+`"`, `"name":"`+valueB+`"`
	var partA, partB []byte
	if ownFirst {
		partB, partA = c.pattern.split("{"+memberB+","+memberA+"}", len("{"+memberB+","))
	} else {
		partA, partB = c.pattern.split("{"+memberA+","+memberB+"}", len("{"+memberA+","))
	}
	a, b := c.hold(kind, partA, partB, false)
	var bodyA io.Reader
	a.run(func(r *http.Request) { bodyA = r.Body })
	b.run(func(r *http.Request) {
		var body io.Reader
		if ownFirst {
			body = io.MultiReader(r.Body, bodyA)
		} else {
			body = io.MultiReader(bodyA, r.Body)
		}
		doc := c.decode(r, body, matrixDocument{Name: valueB, Other: valueA})
		if !ownFirst {
			runQuery(r.Context(), m.db, doc.Other)
		}
		runQuery(r.Context(), m.db, doc.Name)
	})
	b.release()
	a.release()
	m.check(func(sent []sentSpan) {
		checkNoFinding(m.t, nameA, spanOf(m.t, sent, nameA), constants.VulnerabilityTypeSqlInjection)
		c.checkReport(nameB, spanOf(m.t, sent, nameB), valueB, partB, false)
	})
}

// pooledBuffer runs request A, which reads its body into the buffer of the pool, then request B, which writes
// a text of the server over it. The value that B decodes has no data of a request: B has no finding.
func (c *matrixCell) pooledBuffer() {
	m := c.run
	m.t.Helper()
	const kind = "pooled-buffer"
	nameA, nameB := c.name(kind, "a"), c.name(kind, "b")
	valueA, cleanValue := matrixValue(m.marker(nameA)), "clean-server-value-"+m.marker("")
	bodyA, cleanBody := c.pattern.wire(matrixJSON(valueA)), c.pattern.wire(matrixJSON(cleanValue))
	a, b := c.hold(kind, bodyA, c.pattern.wire(matrixJSON(matrixValue(m.marker(nameB)))), false)
	var first, second *byte
	a.run(func(r *http.Request) {
		carrier := <-m.carriers
		defer func() { m.carriers <- carrier }()
		carrier.Reset()
		if _, err := carrier.ReadFrom(r.Body); err != nil {
			m.failed.add("%s: %v", nameA, err)
		}
		first = unsafe.SliceData(carrier.Bytes()) //nolint:gosec // The pointer is only an identity.
		runQuery(r.Context(), m.db, c.decode(r, carrier, matrixDocument{Name: valueA}).Name)
	})
	b.run(func(r *http.Request) {
		carrier := <-m.carriers
		defer func() { m.carriers <- carrier }()
		carrier.Reset()
		carrier.Write(cleanBody)
		second = unsafe.SliceData(carrier.Bytes()) //nolint:gosec // The pointer is only an identity.
		runQuery(r.Context(), m.db, c.decode(r, carrier, matrixDocument{Name: cleanValue}).Name)
	})
	a.release()
	b.release()
	if first == nil || first != second {
		m.t.Errorf("%s: request B did not get the array that held the body of request A", nameB)
	}
	m.check(func(sent []sentSpan) {
		c.checkReport(nameA, spanOf(m.t, sent, nameA), valueA, bodyA, false)
		checkNoFinding(m.t, nameB, spanOf(m.t, sent, nameB), constants.VulnerabilityTypeSqlInjection)
	})
}

// splitString runs request B on a document with one string: the body of A has its first half, and the body of B
// has its second half. Each half has a JSON escape sequence. The value has bytes of 2 requests: it has no taint.
// With sampledOut, request A is not analyzed: its bytes have no taint and no owner.
func (c *matrixCell) splitString(kind string, sampledOut bool) {
	m := c.run
	m.t.Helper()
	nameA, nameB := c.name(kind, "a"), c.name(kind, "b")
	left, right := "left-half-of-"+m.marker(nameA), m.marker(nameB)+"-is-right-half"
	head := `{"name":"` + left + `\u002d`
	partA, partB := c.pattern.split(head+`\u002d`+right+`"}`, len(head))
	a, b := c.hold(kind, partA, partB, sampledOut)
	var bodyA io.Reader
	a.run(func(r *http.Request) {
		c.checkOwners(r, !sampledOut)
		bodyA = r.Body
	})
	b.run(func(r *http.Request) {
		c.checkOwners(r, true)
		doc := c.decode(r, io.MultiReader(bodyA, r.Body), matrixDocument{Name: left + "--" + right})
		if ranges := rangesOfString(doc.Name); len(ranges) != 0 {
			m.failed.add("%s: a string with bytes of 2 requests has taint: %+v", nameB, ranges)
		}
		runQuery(r.Context(), m.db, doc.Name)
	})
	b.release()
	a.release()
	m.check(func(sent []sentSpan) {
		spanA := spanOf(m.t, sent, nameA)
		if sampledOut {
			checkNoEvent(m.t, nameA, spanA)
		}
		checkNoFinding(m.t, nameA, spanA, constants.VulnerabilityTypeSqlInjection)
		checkNoFinding(m.t, nameB, spanOf(m.t, sent, nameB), constants.VulnerabilityTypeSqlInjection)
	})
}

// changedByte runs request B on its own body, after a copy with no hook wrote one byte of request A in the
// string of the document. The value has a byte with no origin: it has no taint.
func (c *matrixCell) changedByte() {
	m := c.run
	m.t.Helper()
	const kind = "changed-byte"
	nameA, nameB := c.name(kind, "a"), c.name(kind, "b")
	if c.pattern.opaque {
		m.t.Logf("%s: not run: the string of the document is not in the bytes of the request body", nameB)
		return
	}
	valueA, valueB := matrixValue(m.marker(nameA)), "token-of-request-"+m.marker(nameB)
	bodyA := c.pattern.wire(matrixJSON(valueA))
	a, b := c.hold(kind, bodyA, c.pattern.wire(matrixJSON(valueB)), false)
	var docA matrixDocument
	a.run(func(r *http.Request) {
		docA = c.decode(r, r.Body, matrixDocument{Name: valueA})
		runQuery(r.Context(), m.db, docA.Name)
	})
	b.run(func(r *http.Request) {
		carrier := bytes.NewBuffer(make([]byte, 0, 4096))
		if _, err := carrier.ReadFrom(r.Body); err != nil {
			m.failed.add("%s: %v", nameB, err)
		}
		at := bytes.Index(carrier.Bytes(), []byte(valueB))
		if at < 0 {
			m.failed.add("%s: the body does not have the value", nameB)
			return
		}
		// The decoded value of A is empty in the cell where the second document does not reach the handler.
		from := docA.Name
		if from == "" {
			from = valueA
		}
		copy(carrier.Bytes()[at:at+1], from)
		doc := c.decode(r, carrier, matrixDocument{Name: valueA[:1] + valueB[1:]})
		if ranges := rangesOfString(doc.Name); len(ranges) != 0 {
			m.failed.add("%s: a string with a byte of no origin has taint: %+v", nameB, ranges)
		}
		runQuery(r.Context(), m.db, doc.Name)
	})
	a.release()
	b.release()
	m.check(func(sent []sentSpan) {
		c.checkReport(nameA, spanOf(m.t, sent, nameA), valueA, bodyA, true)
		checkNoFinding(m.t, nameB, spanOf(m.t, sent, nameB), constants.VulnerabilityTypeSqlInjection)
	})
}

// TestJSONCoverageMatrix measures which ways to decode a JSON request body keep the taint of the body up to a
// SQL query. A cell of the matrix is a decoding pattern in a column (a server and its decoding function). The
// golden file has the result of each cell, for each Go version and JSON implementation, with its reason.
//
// A cell is "detected" only when a small document and 2 large documents each give a finding with the whole
// value. It has only 2 possible results. A finding on a value that is not tainted, or a span with data of
// another request, fails the test in the child process: the golden file cannot accept it.
func TestJSONCoverageMatrix(t *testing.T) {
	if childMode(t) == "" {
		out := runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_DEDUPLICATION_ENABLED=false", childDeadlineEnv+"=10m")
		checkMatrixResults(t, out)
		return
	}
	if len(matrixPatterns) != len(jsonmatrix.Patterns) || len(matrixColumns) != len(jsonmatrix.Columns) {
		t.Fatal("the matrix of the test and the matrix of the golden file do not have the same size")
	}
	m := &matrixRun{t: t, db: sourcesDB(t), failed: &problems{}, carriers: make(chan *bytes.Buffer, 1), owners: map[string]string{}}
	m.carriers <- bytes.NewBuffer(make([]byte, 0, 4096))
	a := startAgent(t, true)
	var cells []*matrixCell
	for columnIndex := range matrixColumns {
		column := &matrixColumns[columnIndex]
		if column.name != jsonmatrix.Columns[columnIndex].Name {
			t.Fatalf("column %d is %q, and the golden file has %q", columnIndex, column.name, jsonmatrix.Columns[columnIndex].Name)
		}
		d := &director{}
		server := serve(t, column.mount(withResponseWriter(d)), false)
		for patternIndex := range matrixPatterns {
			pattern := &matrixPatterns[patternIndex]
			if pattern.name != jsonmatrix.Patterns[patternIndex].Name {
				t.Fatalf("pattern %d is %q, and the golden file has %q", patternIndex, pattern.name, jsonmatrix.Patterns[patternIndex].Name)
			}
			cell := &matrixCell{run: m, column: column, pattern: pattern, director: d, server: server, reports: map[string]matrixReport{}}
			cells = append(cells, cell)
			cell.alone()
			cell.separate("distinct", matrixValue, true)
			// The 2 bodies are equal up to the last bytes of the value.
			cell.separate("partly-equal", func(marker string) string { return "the-same-long-text-in-2-requests-" + marker }, false)
			cell.mixed("mixed-bodies", false)
			cell.mixed("read-ahead", true)
			cell.pooledBuffer()
			cell.splitString("split-string", false)
			cell.splitString("split-string-sampled-out", true)
			cell.changedByte()
		}
	}
	m.failed.check(t)
	sent := a.finishedSpans(t)
	for _, check := range m.checks {
		check(sent)
	}
	m.checkOtherRequests(sent)
	for _, cell := range cells {
		if result, details, ok := cell.result(); ok {
			fmt.Printf("%s | %s | %s | %s | %s\n", matrixResultPrefix, cell.pattern.name, cell.column.name, result, details)
		}
	}
}

func checkMatrixResults(t *testing.T, out string) {
	t.Helper()
	mode, err := jsonmatrix.Mode(runtime.Version(), jsonV2)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("JSON coverage matrix mode: %s", mode)
	results := map[[2]string]jsonmatrix.Measure{}
	for _, line := range strings.Split(out, "\n") {
		if fields := strings.Split(strings.TrimSpace(line), " | "); len(fields) == 5 && fields[0] == matrixResultPrefix {
			results[[2]string{fields[1], fields[2]}] = jsonmatrix.Measure{Result: jsonmatrix.Result(fields[3]), Details: fields[4]}
			t.Logf("%s in the column %s: %s (%s)", fields[1], fields[2], fields[3], fields[4])
		}
	}
	if want := len(jsonmatrix.Patterns) * len(jsonmatrix.Columns); len(results) != want {
		t.Fatalf("the child process gave %d results, want %d:\n%s", len(results), want, out)
	}
	data, err := os.ReadFile(matrixGolden)
	if err != nil {
		t.Fatal(err)
	}
	if *updateJSONMatrix {
		baseline, err := jsonmatrix.Read(data)
		if err != nil {
			t.Fatalf("%s: %v", matrixGolden, err)
		}
		if err := os.WriteFile(matrixGolden, baseline.Update(mode, results), 0o644); err != nil { //nolint:gosec // The golden file is a public file of the repository.
			t.Fatal(err)
		}
		return
	}
	baseline, err := jsonmatrix.Parse(data)
	if err != nil {
		t.Fatalf("%s: %v", matrixGolden, err)
	}
	for _, pattern := range jsonmatrix.Patterns {
		for _, column := range jsonmatrix.Columns {
			want, ok := baseline.Lookup(mode, pattern.Name, column.Name)
			if !ok {
				t.Fatalf("%s has no result for the mode %s: measure it with the flag -update-json-matrix, and write the reason of each result", matrixGolden, mode)
			}
			if got := results[[2]string{pattern.Name, column.Name}]; got.Result != want.Result {
				t.Errorf("%s in the column %s (%s): the result is %q (%s), and %s says %q (%s)", pattern.Name, column.Name, mode, got.Result, got.Details, matrixGolden, want.Result, want.Reason)
			}
		}
	}
}
