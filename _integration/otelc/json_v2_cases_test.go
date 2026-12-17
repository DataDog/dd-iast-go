// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build goexperiment.jsonv2 && go1.27

package otelc_test

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// jsonV2Cases returns the cases of the functions that only the second implementation of encoding/json has.
// The decoder of these functions is one that the application can use: its buffer is memory that the
// application can write.
func jsonV2Cases() []jsonCase {
	const (
		plain       = "plain-value-of-the-document-0123456789"
		escapedText = `escaped\tvalue \"of\" the döcument \/ 0123456789`
		escaped     = "escaped\tvalue \"of\" the döcument / 0123456789"
	)
	// The padding is before the value: the decoder moves the value to larger arrays.
	padding := strings.Repeat("padding-", 100)
	object := func(text string) string { return `{"name":"` + text + `"}` }
	large := `{"padding":"` + padding + `","name":"` + plain + `"}`
	type document struct {
		Name string `json:"name"`
	}
	return []jsonCase{
		{name: "v2-unmarshal", body: object(plain), value: plain, decode: func(source io.Reader) (string, error) {
			data, err := io.ReadAll(source)
			if err != nil {
				return "", err
			}
			var decoded document
			err = jsonv2.Unmarshal(data, &decoded)
			return decoded.Name, err
		}},
		{name: "v2-unmarshal-read-large-document", body: large, value: plain, decode: func(source io.Reader) (string, error) {
			var decoded document
			err := jsonv2.UnmarshalRead(source, &decoded)
			return decoded.Name, err
		}},
		{name: "v2-unmarshal-read-escaped", body: object(escapedText), value: escaped, decode: func(source io.Reader) (string, error) {
			var decoded document
			err := jsonv2.UnmarshalRead(source, &decoded)
			return decoded.Name, err
		}},
		{name: "v2-unmarshal-decode-second-document", body: large + "\n" + object("second-"+plain), value: "second-" + plain,
			decode: func(source io.Reader) (string, error) {
				// The decoder moves the start of the second document to the start of its buffer.
				decoder := jsontext.NewDecoder(source)
				var first, second document
				if err := jsonv2.UnmarshalDecode(decoder, &first); err != nil || first.Name != plain {
					return "", fmt.Errorf("first document %q: %w", first.Name, err)
				}
				err := jsonv2.UnmarshalDecode(decoder, &second)
				return second.Name, err
			}},
		{name: "v2-bytes-buffer", body: large, value: plain, decode: func(source io.Reader) (string, error) {
			// The decoder reads the content of a bytes.Buffer in place.
			var buffer bytes.Buffer
			if _, err := buffer.ReadFrom(source); err != nil {
				return "", err
			}
			var decoded document
			err := jsonv2.UnmarshalRead(&buffer, &decoded)
			return decoded.Name, err
		}},
		{name: "v2-read-value", body: `"` + plain + `"`, value: plain, decode: func(source io.Reader) (string, error) {
			value, err := jsontext.NewDecoder(source).ReadValue()
			return string(bytes.Trim(value, `"`)), err
		}},
		{name: "v2-equal-strings", body: `["` + plain + `","` + plain + `"]`, value: plain, decode: func(source io.Reader) (string, error) {
			// The decoder makes the second string from the first one.
			var decoded []any
			if err := jsonv2.UnmarshalRead(source, &decoded); err != nil || len(decoded) != 2 {
				return "", fmt.Errorf("%d elements: %w", len(decoded), err)
			}
			text, _ := decoded[1].(string)
			return text, nil
		}},
	}
}

// v2Cases runs the cases of the functions that only the second implementation of encoding/json has.
func (w *writableJSON) v2Cases() {
	w.bytesBufferOfTheApplication()
	w.directReadValue()
	w.unmarshalFunctions()
	w.equalStringsOfRequests()
	w.keysOfRequests()
}

// valueOf returns the part of data that has the value.
func valueOf(data []byte, value string) []byte {
	at := bytes.Index(data, []byte(value))
	if at < 0 {
		return nil
	}
	return data[at : at+len(value)]
}

// bytesBufferOfTheApplication: the decoder reads the content of a bytes.Buffer in place. A value that the
// application changed in the buffer, with no hook, is not what the request sent.
func (w *writableJSON) bytesBufferOfTheApplication() {
	const value = "value-in-a-buffer-of-the-application"
	body := `{"name":"` + value + `"}`
	for scenario, change := range map[string]bool{"v2-bytes-buffer-kept": false, "v2-bytes-buffer-changed": true} {
		name := w.name(scenario)
		want := value
		if change {
			want = strings.ToUpper(value)
		}
		w.serve(name, body, func(r *http.Request) (string, error) {
			var buffer bytes.Buffer
			if _, err := buffer.ReadFrom(r.Body); err != nil {
				return "", err
			}
			if change {
				upperCase(valueOf(buffer.Bytes(), value))
			}
			var decoded namedDocument
			err := jsonv2.UnmarshalDecode(jsontext.NewDecoder(&buffer), &decoded)
			if decoded.Name != want {
				w.failed.add("%s: decoded %q", name, decoded.Name)
			}
			return decoded.Name, err
		})
		w.expect(name, want, body, !change, false)
	}
}

// directReadValue: ReadValue gives a part of the buffer of the decoder to the application.
func (w *writableJSON) directReadValue() {
	const value = "value-that-the-decoder-gives-to-the-application"
	body := `{"name":"` + value + `"}`
	for scenario, change := range map[string]bool{"v2-read-value-kept": false, "v2-read-value-changed": true} {
		name := w.name(scenario)
		want := value
		if change {
			want = strings.ToUpper(value)
		}
		w.serve(name, body, func(r *http.Request) (string, error) {
			raw, err := jsontext.NewDecoder(r.Body).ReadValue()
			if err != nil {
				return "", err
			}
			if change {
				upperCase(valueOf(raw, value))
			}
			var decoded namedDocument
			err = jsonv2.Unmarshal(raw, &decoded)
			if decoded.Name != want {
				w.failed.add("%s: decoded %q", name, decoded.Name)
			}
			return decoded.Name, err
		})
		w.expect(name, want, body, !change, false)
	}
}

// unmarshalFunctions: an unmarshal function of the options gets a part of the input, as an unmarshal method does.
func (w *writableJSON) unmarshalFunctions() {
	const value = "value-for-a-function-of-the-options"
	body := `{"name":"` + value + `"}`
	type text struct{ kept string }
	for scenario, change := range map[string]bool{"v2-function-keeps": false, "v2-function-changes": true} {
		name := w.name(scenario)
		want := value
		if change {
			want = strings.ToUpper(value)
		}
		functions := jsonv2.WithUnmarshalers(jsonv2.UnmarshalFunc(func(data []byte, destination *text) error {
			if change {
				upperCase(data)
			}
			destination.kept = string(bytes.Trim(data, `"`))
			return nil
		}))
		w.serve(name, body, func(r *http.Request) (string, error) {
			data, err := io.ReadAll(r.Body)
			if err != nil {
				return "", err
			}
			var decoded struct {
				Name text `json:"name"`
			}
			err = jsonv2.Unmarshal(data, &decoded, functions)
			if decoded.Name.kept != want {
				w.failed.add("%s: the function kept %q", name, decoded.Name.kept)
			}
			return decoded.Name.kept, err
		})
		w.expect(name, want, body, !change, false)
	}
}

// equalStringsOfRequests: a decoder keeps the strings that it made, and gives them again for an equal text. 2
// open requests send the same value to 1 decoder of the application, one after the other: each report has the
// body of its own request. The same value from a constant of the program then gives no finding.
func (w *writableJSON) equalStringsOfRequests() {
	const value = "same-value-in-2-requests-0123456789"
	document := func(tail string) string { return `{"name":"` + value + `","tail":"` + tail + `"}` }
	first, second := document("tail-of-request-a-aaaaaaaa"), document("tail-of-request-b-bbbbbbbb")
	decoder := jsontext.NewDecoder(strings.NewReader(""))
	decode := func(source func(r *http.Request) io.Reader) func(r *http.Request) {
		return func(r *http.Request) {
			decoder.Reset(source(r))
			var decoded map[string]any
			if err := jsonv2.UnmarshalDecode(decoder, &decoded); err != nil || decoded["name"] != value {
				w.failed.add("%s: decoded %v: %v", r.Header.Get("X-Case"), decoded["name"], err)
			}
			text, _ := decoded["name"].(string)
			runQuery(r.Context(), w.db, text)
		}
	}
	body := func(r *http.Request) io.Reader { return r.Body }
	a := w.director.hold(w.t, w.tr, w.name("v2-equal-strings/a"), postJSON(first))
	a.run(decode(body))
	b := w.director.hold(w.t, w.tr, w.name("v2-equal-strings/b"), postJSON(second))
	b.run(decode(body))
	c := w.director.hold(w.t, w.tr, w.name("v2-equal-strings/constant"), postJSON(`{}`))
	c.run(decode(func(*http.Request) io.Reader { return strings.NewReader(document("tail-of-a-constant")) }))
	c.release()
	b.release()
	a.release()
	w.expect(w.name("v2-equal-strings/a"), value, first, true, false)
	w.expect(w.name("v2-equal-strings/b"), value, second, true, false)
	w.expect(w.name("v2-equal-strings/constant"), value, "", false, false)
	w.expectAbsent(w.name("v2-equal-strings/a"), "request-b")
	w.expectAbsent(w.name("v2-equal-strings/b"), "request-a")
}

// keysOfRequests: the key of an object is a string of the document, as a value is. A key with bytes of 2 open
// requests gives no finding, in a map of strings and in an object that is decoded into a value of type any. A
// key with bytes of 1 request only gives a finding with the body of that request.
func (w *writableJSON) keysOfRequests() {
	const key = "sample-key-from-two-requests-0123456789"
	document := func(tail string) string { return `{"` + key + `":"` + tail + `"}` }
	first, second := document("tail-of-request-a-aaaaaaaa"), document("tail-of-request-b-bbbbbbbb")
	destinations := map[string]func(data []byte) (string, error){
		"map-of-strings": func(data []byte) (string, error) {
			var decoded map[string]string
			err := jsonv2.Unmarshal(data, &decoded)
			for name := range decoded {
				return name, err
			}
			return "", err
		},
		"any": func(data []byte) (string, error) {
			var decoded any
			err := jsonv2.Unmarshal(data, &decoded)
			object, _ := decoded.(map[string]any)
			for name := range object {
				return name, err
			}
			return "", err
		},
	}
	for destination, keyOf := range destinations {
		query := func(r *http.Request, data []byte) {
			name, err := keyOf(data)
			if err != nil || name != key {
				w.failed.add("%s: decoded the key %q: %v", r.Header.Get("X-Case"), name, err)
			}
			runQuery(r.Context(), w.db, name)
		}
		var other []byte
		a := w.director.hold(w.t, w.tr, w.name("v2-keys/"+destination+"/a"), postJSON(first))
		a.run(func(r *http.Request) {
			var err error
			if other, err = io.ReadAll(r.Body); err != nil || len(other) != len(first) {
				w.failed.add("%s: read %d bytes: %v", r.Header.Get("X-Case"), len(other), err)
			}
		})
		b := w.director.hold(w.t, w.tr, w.name("v2-keys/"+destination+"/b"), postJSON(second))
		b.run(func(r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil || len(body) != len(second) || len(other) < 10 {
				w.failed.add("%s: read %d bytes: %v", r.Header.Get("X-Case"), len(body), err)
				return
			}
			// The first 8 bytes of the key come from the body of request A, and the rest from the body of request B.
			mixed := `{"` + string(other[2:10]) + string(body[10:])
			if mixed != second {
				w.failed.add("%s: the document is %q", r.Header.Get("X-Case"), mixed)
			}
			query(r, []byte(mixed))
		})
		b.release()
		// Request A decodes its own bytes: the positive control.
		a.run(func(r *http.Request) { query(r, other) })
		a.release()
		w.expect(w.name("v2-keys/"+destination+"/a"), key, first, true, false)
		w.expect(w.name("v2-keys/"+destination+"/b"), key, second, false, false)
		w.expectAbsent(w.name("v2-keys/"+destination+"/a"), "request-b")
		w.expectAbsent(w.name("v2-keys/"+destination+"/b"), "request-a")
	}
}
