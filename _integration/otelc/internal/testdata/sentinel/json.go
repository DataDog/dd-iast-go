// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"unsafe"
)

type jsonValue struct {
	Name    string `json:"name"`
	Escaped string `json:"escaped"`
}

// stringFromBody returns an error unless each byte of the string has the body of the request as its source.
func stringFromBody(r *http.Request, value string) error {
	return fromBody(r, unsafe.Slice(unsafe.StringData(value), len(value))) //nolint:gosec // The bytes of the string are only read.
}

// jsonDecodeRanges decodes a request body with a json.Decoder: a string that the decoder copies from its
// buffer, and a string with escapes, which the decoder writes byte by byte.
func jsonDecodeRanges() error {
	const name, escaped = "sentinel-json-value", "sentinel\tjson \"escaped\" value"
	request := sentinelRequest{method: http.MethodPost, target: "/", contentType: "application/json",
		body: `{"name":"` + name + `","escaped":"sentinel\tjson \"escaped\" value"}`}
	return request.serve(func(r *http.Request) error {
		var value jsonValue
		if err := json.NewDecoder(r.Body).Decode(&value); err != nil || value.Name != name || value.Escaped != escaped {
			return fmt.Errorf("decoded %+v: %w", value, err)
		}
		if err := stringFromBody(r, value.Name); err != nil {
			return fmt.Errorf("string with no escape: %w", err)
		}
		if err := stringFromBody(r, value.Escaped); err != nil {
			return fmt.Errorf("string with escapes: %w", err)
		}
		return nil
	})
}

// jsonRefillRanges decodes 2 documents of a request body with 1 json.Decoder. The decoder reads the start of
// the second document with the first one, then moves it to the start of its buffer, and to a larger array:
// the second document is larger than the first array of the decoder.
func jsonRefillRanges() error {
	first, second := "sentinel-first-document", "sentinel-second-document-"+strings.Repeat("x", 1200)
	request := sentinelRequest{method: http.MethodPost, target: "/", contentType: "application/json",
		body: `{"name":"` + first + `"} {"name":"` + second + `"}`}
	return request.serve(func(r *http.Request) error {
		decoder := json.NewDecoder(r.Body)
		for _, want := range []string{first, second} {
			var value jsonValue
			if err := decoder.Decode(&value); err != nil || value.Name != want {
				return fmt.Errorf("decoded %.40q, want %.40q: %w", value.Name, want, err)
			}
			if err := stringFromBody(r, value.Name); err != nil {
				return fmt.Errorf("document %.40q: %w", want, err)
			}
		}
		return nil
	})
}

// jsonV2DecodeRanges decodes 2 documents of a request body with 1 json.Decoder, with the cases of the second
// implementation of encoding/json: its first array has 64 bytes, so it moves the first document to larger
// arrays; it moves the start of the second document to the start of its buffer; and it makes the second of 2
// equal strings from the first one.
func jsonV2DecodeRanges() error {
	const text = "sentinel-equal-text-0123456789"
	long := "sentinel-long-document-" + strings.Repeat("y", 300)
	request := sentinelRequest{method: http.MethodPost, target: "/", contentType: "application/json",
		body: `{"name":"` + long + `"} ["` + text + `","` + text + `","sentinel\tjson \"escaped\" value"]`}
	return request.serve(func(r *http.Request) error {
		decoder := json.NewDecoder(r.Body)
		var value jsonValue
		if err := decoder.Decode(&value); err != nil || value.Name != long {
			return fmt.Errorf("decoded %.40q: %w", value.Name, err)
		}
		if err := stringFromBody(r, value.Name); err != nil {
			return fmt.Errorf("string that the decoder moved: %w", err)
		}
		var texts []string
		if err := decoder.Decode(&texts); err != nil || len(texts) != 3 || texts[0] != text || texts[1] != text {
			return fmt.Errorf("decoded %.40q: %w", texts, err)
		}
		for i, got := range texts {
			if err := stringFromBody(r, got); err != nil {
				return fmt.Errorf("string %d of the second document: %w", i+1, err)
			}
		}
		return nil
	})
}
