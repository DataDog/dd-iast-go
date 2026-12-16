// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

// formPart is a part of a multipart form: a field with a value, or a file when it has a file name.
type formPart struct{ name, file, content string }

// multipartRequest returns a POST request with the parts as its multipart form, and the bytes of its body.
func multipartRequest(t *testing.T, target string, parts ...formPart) (request, string) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.SetBoundary("boundary-of-the-test-form"); err != nil {
		t.Fatal(err)
	}
	for _, part := range parts {
		var err error
		if part.file == "" {
			err = writer.WriteField(part.name, part.content)
		} else {
			var file io.Writer
			if file, err = writer.CreateFormFile(part.name, part.file); err == nil {
				_, err = io.WriteString(file, part.content)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return request{method: http.MethodPost, target: target, contentType: writer.FormDataContentType(), body: bytes.NewReader(body.Bytes())}, body.String()
}

// formReads are the ways for a handler to read the field "field" of a multipart form.
var formReads = map[string]func(r *http.Request) (string, error){
	"form-value":      func(r *http.Request) (string, error) { return r.FormValue("field"), nil },
	"post-form-value": func(r *http.Request) (string, error) { return r.PostFormValue("field"), nil },
	"direct": func(r *http.Request) (string, error) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			return "", err
		}
		return r.MultipartForm.Value["field"][0], nil
	},
	"values-get": func(r *http.Request) (string, error) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			return "", err
		}
		return r.PostForm.Get("field"), nil
	},
	"file": func(r *http.Request) (string, error) {
		file, _, err := r.FormFile("upload")
		if err != nil {
			return "", err
		}
		content, err := io.ReadAll(file)
		return string(content), err
	},
}

// TestMultipartFormFieldSource checks that the value of a field of a multipart form reaches a SQL sink with
// the multipart parameter origin and the name of the field, through each accessor of net/http.
func TestMultipartFormFieldSource(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false")
		return
	}
	if got := telemetry.InstrumentedSource[constants.OriginHttpRequestMultipartParameter].Load(); got != 1 {
		t.Errorf("%d instrumented sources of the multipart origin, want 1", got)
	}
	db := sourcesDB(t)
	var failed problems
	mux := http.NewServeMux()
	mux.HandleFunc("/form/", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		read := formReads[strings.TrimPrefix(r.URL.Path, "/form/")]
		if read == nil {
			failed.add("%s: unknown read %s", name, r.URL.Path)
			return
		}
		value, err := read(r)
		if err != nil {
			failed.add("%s: read: %v", name, err)
		}
		runQuery(r.Context(), db, value)
	})
	var held director
	mux.Handle("/held", &held)

	a := startAgent(t, true)
	type expectation struct {
		name, text string
		part       taintedPart
	}
	var want []expectation
	field := func(value string) taintedPart {
		// The report keeps the first 250 characters of a value.
		shown := value[:min(len(value), 250)]
		return taintedPart{value: shown, origin: constants.OriginHttpRequestMultipartParameter, name: "field", source: shown}
	}
	expect := func(name string, part taintedPart) {
		want = append(want, expectation{name, queryPrefix + part.value + querySuffix, part})
	}
	for _, tr := range transports(t, mux) {
		send := func(name string, r request) string {
			name = tr.name + "/" + name
			r.headers = map[string]string{"X-Case": name}
			tr.do(t, r)
			return name
		}
		for _, read := range []string{"form-value", "post-form-value", "direct", "values-get"} {
			value := read + "-field-" + tr.name
			r, _ := multipartRequest(t, "/form/"+read, formPart{name: "other", content: "other-value"}, formPart{name: "field", content: value})
			expect(send(read, r), field(value))
		}

		// The value is larger than the buffer of the form reader: it comes from several reads of the body.
		large := strings.Repeat("large-field-"+tr.name+"-", 600)[:6000]
		r, _ := multipartRequest(t, "/form/direct", formPart{name: "field", content: large})
		expect(send("large", r), field(large))

		// The query string has a field with the same name: FormValue returns it, and PostFormValue returns the
		// field of the form.
		query, form := "query-value-"+tr.name, "form-value-"+tr.name
		r, _ = multipartRequest(t, "/form/form-value?field="+query, formPart{name: "field", content: form})
		expect(send("query-first", r), taintedPart{value: query, origin: constants.OriginHttpRequestParameter, name: "field", source: query})
		r, _ = multipartRequest(t, "/form/post-form-value?field="+query, formPart{name: "field", content: form})
		expect(send("form-with-query", r), field(form))

		// The content of a file keeps the origin of the body.
		content := "file-content-" + tr.name
		r, raw := multipartRequest(t, "/form/file", formPart{name: "upload", file: "upload.txt", content: content}, formPart{name: "field", content: "field-next-to-a-file"})
		expect(send("file", r), taintedPart{value: content, origin: constants.OriginHttpRequestBody, source: raw[:250]})

		// 2 requests are open at the same time: each one reads its form, then the other one runs its query.
		first, second := "first-open-"+tr.name, "second-open-"+tr.name
		var values [2]string
		open := func(i int, value string) *heldRequest {
			r, _ := multipartRequest(t, "/held", formPart{name: "field", content: value})
			h := held.hold(t, tr, tr.name+"/open-"+value, r)
			h.run(func(r *http.Request) { values[i] = r.FormValue("field") })
			return h
		}
		one, two := open(0, first), open(1, second)
		two.run(func(r *http.Request) { runQuery(r.Context(), db, values[1]) })
		one.run(func(r *http.Request) { runQuery(r.Context(), db, values[0]) })
		one.release()
		two.release()
		expect(tr.name+"/open-"+first, field(first))
		expect(tr.name+"/open-"+second, field(second))

		// The hook visits each value of the form 1 time, and no file. Each accessor call counts 1 parameter.
		before := make(map[constants.Origin]uint64)
		for origin, counter := range telemetry.ExecutedSource.Each {
			before[origin] = counter.Load()
		}
		r, _ = multipartRequest(t, "/form/form-value", formPart{name: "field", content: "counted-1"}, formPart{name: "field", content: "counted-2"},
			formPart{name: "upload", file: "upload.txt", content: "counted-file"}, formPart{name: "other", content: "counted-3"})
		expect(send("counted", r), field("counted-1"))
		wanted := map[constants.Origin]uint64{
			constants.OriginHttpRequestMultipartParameter: 3, constants.OriginHttpRequestParameter: 1, constants.OriginHttpRequestBody: 1,
		}
		for origin, counter := range telemetry.ExecutedSource.Each {
			if count, checked := wanted[origin]; checked && counter.Load()-before[origin] != count {
				t.Errorf("%s: %d executed sources of %v, want %d", tr.name, counter.Load()-before[origin], origin, count)
			}
		}
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	for _, expected := range want {
		checkFinding(t, expected.name, spanOf(t, sent, expected.name), constants.VulnerabilityTypeSqlInjection, expected.text, expected.part)
	}
}
