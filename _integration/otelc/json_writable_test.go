// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
)

// upperCase changes the lower case letters of b, in the memory that it gets.
func upperCase(b []byte) {
	for i, c := range b {
		if 'a' <= c && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
}

// changedJSON and changedText change the bytes that the decoder gives them, then keep them as a string.
type changedJSON struct{ text string }

func (c *changedJSON) UnmarshalJSON(data []byte) error {
	upperCase(data)
	c.text = string(bytes.Trim(data, `"`))
	return nil
}

type changedText struct{ text string }

func (c *changedText) UnmarshalText(text []byte) error {
	upperCase(text)
	c.text = string(text)
	return nil
}

// keptJSON keeps the bytes that the decoder gives it, and does not change them.
type keptJSON struct{ text string }

func (k *keptJSON) UnmarshalJSON(data []byte) error {
	k.text = string(bytes.Trim(data, `"`))
	return nil
}

// writableJSON runs the cases of one transport with one trust rule for labels on memory that the application
// can write: the default rule trusts such a label while its bytes are equal to the copy that was taken with the
// label, and the other rule never trusts it.
type writableJSON struct {
	t         *testing.T
	tr        transport
	director  *director
	db        *sql.DB
	failed    *problems
	neverRule bool
	checks    *[]func(sent []sentSpan)
}

func (w *writableJSON) name(scenario string) string {
	rule := "snapshot-rule"
	if w.neverRule {
		rule = "never-trust-rule"
	}
	return w.tr.name + "/" + rule + "/json/" + scenario
}

func postJSON(body string) request {
	return request{method: http.MethodPost, target: "/", contentType: "application/json", body: strings.NewReader(body)}
}

// expect checks the report of the request: a finding with the value as its only tainted part and the body as
// its source, or no finding. A value in memory that only the decoder writes is detected with both rules.
func (w *writableJSON) expect(name, value, body string, snapshotRule, neverRule bool) {
	*w.checks = append(*w.checks, func(sent []sentSpan) {
		span := spanOf(w.t, sent, name)
		if (w.neverRule && !neverRule) || (!w.neverRule && !snapshotRule) {
			checkNoFinding(w.t, name, span, constants.VulnerabilityTypeSqlInjection)
			return
		}
		checkFinding(w.t, name, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+value+querySuffix,
			taintedPart{value: value, origin: constants.OriginHttpRequestBody, source: body})
	})
}

func (w *writableJSON) expectAbsent(name, text string) {
	*w.checks = append(*w.checks, func(sent []sentSpan) {
		if bytes.Contains(spanOf(w.t, sent, name).raw, []byte(text)) {
			w.t.Errorf("%s: the span has %q, which is data of another request", name, text)
		}
	})
}

// serve runs one request whose handler decodes the body, and puts the string that decode returns in a query.
func (w *writableJSON) serve(name, body string, decode func(r *http.Request) (string, error)) {
	w.director.serve(w.t, w.tr, name, postJSON(body), func(r *http.Request) {
		value, err := decode(r)
		if err != nil {
			w.failed.add("%s: %v", name, err)
		}
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			w.failed.add("%s: %v", name, err)
		}
		runQuery(r.Context(), w.db, value)
	})
}

type namedDocument struct {
	Name string `json:"name"`
}

// overwrittenWithSameBytes: the application copies bytes of request A over the part of the body of request B
// that has the same bytes, with no hook, then decodes the body. The decoded value is byte for byte what request
// B sent: the default rule reports it with the body of request B.
func (w *writableJSON) overwrittenWithSameBytes() {
	const value = "same-value-in-2-bodies-0123456789"
	document := func(tail string) string { return `{"name":"` + value + `","tail":"` + tail + `"}` }
	first, second := document("tail-of-request-a-aaaaaaaa"), document("tail-of-request-b-bbbbbbbb")
	equal := strings.Index(first, `,"tail"`)
	var other []byte
	decode := func(r *http.Request, data []byte) {
		var decoded namedDocument
		if err := json.Unmarshal(data, &decoded); err != nil || decoded.Name != value {
			w.failed.add("%s: decoded %q: %v", r.Header.Get("X-Case"), decoded.Name, err)
		}
		runQuery(r.Context(), w.db, decoded.Name)
	}
	a := w.director.hold(w.t, w.tr, w.name("same-bytes/a"), postJSON(first))
	a.run(func(r *http.Request) {
		var err error
		if other, err = io.ReadAll(r.Body); err != nil || len(other) != len(first) {
			w.failed.add("%s: read %d bytes: %v", r.Header.Get("X-Case"), len(other), err)
		}
	})
	b := w.director.hold(w.t, w.tr, w.name("same-bytes/b"), postJSON(second))
	b.run(func(r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) != len(second) || len(other) < equal {
			w.failed.add("%s: read %d bytes: %v", r.Header.Get("X-Case"), len(body), err)
			return
		}
		copy(body[:equal], other[:equal])
		decode(r, body)
	})
	// Request A decodes its own bytes while request B is open.
	a.run(func(r *http.Request) { decode(r, other) })
	b.release()
	a.release()
	w.expect(w.name("same-bytes/a"), value, first, true, false)
	w.expect(w.name("same-bytes/b"), value, second, true, false)
	w.expectAbsent(w.name("same-bytes/a"), "request-b")
	w.expectAbsent(w.name("same-bytes/b"), "request-a")
}

// privateBuffer: a decoder on the body, into a type that runs no code of the application. Only the decoder
// writes its buffer, also for a body that is larger than the first array of the buffer.
func (w *writableJSON) privateBuffer() {
	const value = "value-in-the-buffer-of-the-decoder-0123456789"
	for scenario, body := range map[string]string{
		"plain-struct": `{"name":"` + value + `"}`,
		"large-body":   `{"padding":"` + strings.Repeat("padding-", 300) + `","name":"` + value + `"}`,
	} {
		name := w.name(scenario)
		w.serve(name, body, func(r *http.Request) (string, error) {
			var decoded namedDocument
			err := json.NewDecoder(r.Body).Decode(&decoded)
			return decoded.Name, err
		})
		w.expect(name, value, body, true, true)
	}
}

// stringOfBody: the application converts the body, which is in memory that it can write, to a string, then
// decodes the string.
func (w *writableJSON) stringOfBody() {
	const value = "value-in-a-string-of-the-body-0123456789"
	body := `{"name":"` + value + `"}`
	name := w.name("string-of-body")
	w.serve(name, body, func(r *http.Request) (string, error) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			return "", err
		}
		var decoded namedDocument
		err = json.NewDecoder(strings.NewReader(string(data))).Decode(&decoded)
		return decoded.Name, err
	})
	w.expect(name, value, body, true, false)
}

// unmarshalMethods: the decoder gives a part of its input to a method of the application. A method that
// changes these bytes gets a value that the request did not send: no finding. A method that keeps them gets a
// value on memory that the application can write.
func (w *writableJSON) unmarshalMethods() {
	const value = "value-for-a-method-of-the-application"
	body := `{"name":"` + value + `"}`
	changed := strings.ToUpper(value)
	for scenario, decode := range map[string]func(r *http.Request) (string, error){
		"method-changes-json": func(r *http.Request) (string, error) {
			var decoded struct {
				Name changedJSON `json:"name"`
			}
			err := json.NewDecoder(r.Body).Decode(&decoded)
			return decoded.Name.text, err
		},
		"method-changes-text": func(r *http.Request) (string, error) {
			var decoded struct {
				Name changedText `json:"name"`
			}
			err := json.NewDecoder(r.Body).Decode(&decoded)
			return decoded.Name.text, err
		},
		"method-changes-text-of-all-the-body": func(r *http.Request) (string, error) {
			data, err := io.ReadAll(r.Body)
			if err != nil {
				return "", err
			}
			var decoded struct {
				Name changedText `json:"name"`
			}
			err = json.Unmarshal(data, &decoded)
			return decoded.Name.text, err
		},
	} {
		name := w.name(scenario)
		w.serve(name, body, func(r *http.Request) (string, error) {
			got, err := decode(r)
			if got != changed {
				w.failed.add("%s: the method kept %q", name, got)
			}
			return got, err
		})
		w.expect(name, changed, body, false, false)
	}
	name := w.name("method-keeps-json")
	w.serve(name, body, func(r *http.Request) (string, error) {
		var decoded struct {
			Name keptJSON `json:"name"`
		}
		err := json.NewDecoder(r.Body).Decode(&decoded)
		return decoded.Name.text, err
	})
	w.expect(name, value, body, true, false)
}

// interfaceField: a field with an interface type can hold a value of the application with an unmarshal method,
// so the input of the decode is memory that the application can write.
func (w *writableJSON) interfaceField() {
	const value = "value-for-a-field-of-interface-type"
	body := `{"name":"` + value + `"}`
	type document struct {
		Name any `json:"name"`
	}
	name := w.name("interface-field-empty")
	w.serve(name, body, func(r *http.Request) (string, error) {
		var decoded document
		err := json.NewDecoder(r.Body).Decode(&decoded)
		text, _ := decoded.Name.(string)
		return text, err
	})
	w.expect(name, value, body, true, false)

	name = w.name("interface-field-with-a-method-that-keeps")
	w.serve(name, body, func(r *http.Request) (string, error) {
		kept := &keptJSON{}
		decoded := document{Name: kept}
		err := json.NewDecoder(r.Body).Decode(&decoded)
		return kept.text, err
	})
	w.expect(name, value, body, true, false)

	name = w.name("interface-field-with-a-method-that-changes")
	w.serve(name, body, func(r *http.Request) (string, error) {
		changed := &changedJSON{}
		decoded := document{Name: changed}
		err := json.NewDecoder(r.Body).Decode(&decoded)
		return changed.text, err
	})
	w.expect(name, strings.ToUpper(value), body, false, false)
}

// concurrentMap: another goroutine writes a map of the destination during the decode. The document does not
// set the map, so the decoder does not read it; the hooks must not read it either.
func (w *writableJSON) concurrentMap() {
	const value = "value-next-to-a-map-that-changes-0123456789"
	body := `{"name":"` + value + `"}`
	name := w.name("concurrent-map")
	w.serve(name, body, func(r *http.Request) (string, error) {
		var decoded struct {
			Name   string         `json:"name"`
			Counts map[string]int `json:"counts"`
		}
		decoded.Counts = map[string]int{}
		stop := make(chan struct{})
		var writer sync.WaitGroup
		writer.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
					decoded.Counts[string(rune('a'+i%26))] = i
				}
			}
		})
		defer writer.Wait()
		defer close(stop)
		for range 200 {
			if err := json.Unmarshal([]byte(`{"name":"a constant"}`), &decoded); err != nil {
				return "", err
			}
		}
		err := json.NewDecoder(r.Body).Decode(&decoded)
		return decoded.Name, err
	})
	w.expect(name, value, body, true, true)
}

// TestJSONOnWritableBuffers checks the strings that a handler decodes from JSON text in memory that the
// application can write, or that the decoder gives to code of the application. A value is reported only when
// its bytes are those that the request sent, and each report has only the data of its own request.
func TestJSONOnWritableBuffers(t *testing.T) {
	if jsonV2 {
		t.Skip("this build has the second implementation of encoding/json")
	}
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_DEDUPLICATION_ENABLED=false", "DD_IAST_TRUNCATION_MAX_VALUE=4096")
		return
	}
	if !testcontrol.Available() {
		t.Fatal("the test controls of the woven runtime are not available")
	}
	db := sourcesDB(t)
	var failed problems
	a := startAgent(t, true)
	var checks []func(sent []sentSpan)
	t.Cleanup(func() { testcontrol.ObservedWritesOnly(false) })
	for _, http2 := range []bool{false, true} {
		for _, neverRule := range []bool{false, true} {
			testcontrol.ObservedWritesOnly(neverRule)
			d := &director{}
			tr := serve(t, httptrace.WrapHandler(d, "test", "test"), http2)
			w := &writableJSON{t: t, tr: tr, director: d, db: db, failed: &failed, neverRule: neverRule, checks: &checks}
			w.overwrittenWithSameBytes()
			w.privateBuffer()
			w.stringOfBody()
			w.unmarshalMethods()
			w.interfaceField()
			w.concurrentMap()
		}
	}
	testcontrol.ObservedWritesOnly(false)
	failed.check(t)
	sent := a.finishedSpans(t)
	for _, check := range checks {
		check(sent)
	}
}
