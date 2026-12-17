// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

// jsonCase is a way for a handler to get a string from a JSON document.
type jsonCase struct {
	name string
	// body is the JSON text that the request sends.
	body string
	// value is the string that the handler puts in its query.
	value string
	// decode returns the string that it decodes from the source, which gives the bytes of body.
	decode func(source io.Reader) (string, error)
}

// decodeWith returns the 2 forms of a case: json.Unmarshal on all the bytes of the source, and a json.Decoder
// on the source. pick decodes the document with the function that it gets, and returns the string.
func decodeWith(name, body, value string, pick func(decode func(any) error) (string, error)) []jsonCase {
	return []jsonCase{
		{name: "unmarshal-" + name, body: body, value: value, decode: func(source io.Reader) (string, error) {
			data, err := io.ReadAll(source)
			if err != nil {
				return "", err
			}
			return pick(func(v any) error { return json.Unmarshal(data, v) })
		}},
		{name: "decoder-" + name, body: body, value: value, decode: func(source io.Reader) (string, error) {
			return pick(json.NewDecoder(source).Decode)
		}},
	}
}

func jsonCases() []jsonCase {
	const (
		plain = "plain-value-of-the-document-0123456789"
		// The decoder writes the text of a string with escapes byte by byte, in a new array.
		escapedText = `escaped\tvalue \"of\" the döcument \/ 0123456789`
		escaped     = "escaped\tvalue \"of\" the döcument / 0123456789"
		quoted      = "quoted-value-of-the-document-0123456789"
	)
	// The padding is before the value: the decoder gets the value in a later read, in a larger array.
	padding := strings.Repeat("padding-", 100)
	long := strings.Repeat("long-value-", 80)
	object := func(text string) string { return `{"name":"` + text + `"}` }
	field := func(decode func(any) error) (string, error) {
		var document struct {
			Name string `json:"name"`
		}
		err := decode(&document)
		return document.Name, err
	}
	var cases []jsonCase
	cases = append(cases, decodeWith("struct-field", object(plain), plain, field)...)
	cases = append(cases, decodeWith("struct-field-escaped", object(escapedText), escaped, field)...)
	cases = append(cases, decodeWith("map-of-strings", object(plain), plain, func(decode func(any) error) (string, error) {
		var document map[string]string
		err := decode(&document)
		return document["name"], err
	})...)
	cases = append(cases, decodeWith("map-of-any", object(plain), plain, func(decode func(any) error) (string, error) {
		var document map[string]any
		err := decode(&document)
		text, _ := document["name"].(string)
		return text, err
	})...)
	cases = append(cases, decodeWith("map-of-any-escaped", object(escapedText), escaped, func(decode func(any) error) (string, error) {
		var document map[string]any
		err := decode(&document)
		text, _ := document["name"].(string)
		return text, err
	})...)
	cases = append(cases, decodeWith("slice-of-strings", `["`+plain+`"]`, plain, func(decode func(any) error) (string, error) {
		var document []string
		if err := decode(&document); err != nil || len(document) != 1 {
			return "", fmt.Errorf("%d elements: %w", len(document), err)
		}
		return document[0], nil
	})...)
	cases = append(cases, decodeWith("any", `"`+plain+`"`, plain, func(decode func(any) error) (string, error) {
		var document any
		err := decode(&document)
		text, _ := document.(string)
		return text, err
	})...)
	cases = append(cases, decodeWith("any-object", object(plain), plain, func(decode func(any) error) (string, error) {
		var document any
		err := decode(&document)
		object, _ := document.(map[string]any)
		text, _ := object["name"].(string)
		return text, err
	})...)
	cases = append(cases, decodeWith("string-option", `{"name":"\"`+quoted+`\""}`, quoted, func(decode func(any) error) (string, error) {
		var document struct {
			Name string `json:"name,string"`
		}
		err := decode(&document)
		return document.Name, err
	})...)
	cases = append(cases, decodeWith("large-document", `{"padding":"`+padding+`","name":"`+plain+`"}`, plain, field)...)
	cases = append(cases, decodeWith("large-value", object(long), long, field)...)
	cases = append(cases, jsonCase{name: "decoder-read-ahead", body: object("first-"+plain) + " " + object("second-"+plain), value: "second-" + plain,
		decode: func(source io.Reader) (string, error) {
			// The first read of the decoder gets the 2 documents.
			decoder := json.NewDecoder(source)
			var first, second struct {
				Name string `json:"name"`
			}
			if err := decoder.Decode(&first); err != nil || first.Name != "first-"+plain {
				return "", fmt.Errorf("first document %q: %w", first.Name, err)
			}
			err := decoder.Decode(&second)
			return second.Name, err
		}})
	return cases
}

// TestJSONPropagationInReport checks that a query with a string that a handler decodes from the JSON body of
// its request gives a finding with the decoded text as its tainted part, and the body as its source. Each case
// runs a second time with the same document from a reader that has no request data: that query gives no
// finding.
func TestJSONPropagationInReport(t *testing.T) {
	if jsonV2 {
		t.Skip("this build has the second implementation of encoding/json")
	}
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_TRUNCATION_MAX_VALUE=4096", "DD_IAST_MAX_RANGE_COUNT=100")
		return
	}
	cases := jsonCases()
	var failed problems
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
				source = &plainReader{data: []byte(c.body)}
			}
			value, err := c.decode(source)
			if err != nil || value != c.value {
				failed.add("%s: decoded %q: %v", name, value, err)
			}
			// The report gives the bytes of the body that the handler read: the handler reads all of them.
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				failed.add("%s: %v", name, err)
			}
			runQuery(r.Context(), db, value)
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
				tr.do(t, request{method: http.MethodPost, target: "/case/" + c.name + "?clean=" + clean, contentType: "application/json",
					body: strings.NewReader(c.body), headers: map[string]string{"X-Case": name}})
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
		checkFinding(t, name, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+c.value+querySuffix,
			taintedPart{value: c.value, origin: constants.OriginHttpRequestBody, source: c.body})
	}
}
