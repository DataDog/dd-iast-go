// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// textValue gets the bytes of a JSON string through its method, and keeps their mask at the time of the call.
type textValue struct {
	text, mask string
	fixture    *readerCase
}

func (v *textValue) UnmarshalText(text []byte) error {
	v.text, v.mask = string(text), v.fixture.mask(bytesText(text))
	return nil
}

// trusted returns the mask of a value of n bytes whose labels are, or were, on memory that the application
// can write: the source B with the snapshots of the product, and other with observed writes only.
func (c *readerCase) trusted(n int, other string) string {
	if c.observedOnly {
		return repeat(other, n)
	}
	return repeat("B", n)
}

func (c *readerCase) expectString(what, got, want string) {
	c.t.Helper()
	if mask := c.mask(got); mask != want {
		c.t.Errorf("%s: %s: mask %s, want %s", c.name, what, mask, want)
	}
}

// labelledBytes returns a copy of text on the heap, with the label of the source B on each byte.
func (c *readerCase) labelledBytes(text string) []byte {
	c.t.Helper()
	data := []byte(text)
	kept = append(kept, data)
	if heapranges.SetLabel(bytesData(data), uintptr(len(data)), c.b, heapranges.Exposed) != heapranges.SetComplete {
		c.t.Fatal("cannot label the document")
	}
	return data
}

// moreJSONRanges checks the ranges of the values of other destination types, and of other inputs.
func moreJSONRanges(c *readerCase) {
	const name = "request-value"

	c.run("Unmarshal of bytes that the application can write", func(t *testing.T) {
		data := c.labelledBytes(`{"name":"` + name + `","escaped":"a\nb","count":"\"12\""}`)
		var value jsonDocument
		if err := json.Unmarshal(data, &value); err != nil || value.Name != name || value.Escaped != "a\nb" || value.Count != "12" {
			t.Fatalf("decoded %+v: %v", value, err)
		}
		c.expectString("plain string", value.Name, c.trusted(len(name), "."))
		c.expectString("escaped string", value.Escaped, c.trusted(3, "."))
		c.expectString("string of a quoted value", value.Count, c.trusted(2, "."))
		c.expect("the document keeps its labels", data, repeat("B", len(data)))
	})

	c.run("destinations with no static type", func(t *testing.T) {
		document := `{"name":"` + name + `","list":["` + name + `","b\tc"],"deep":{"key":"` + name + `"}}`
		var object map[string]any
		if err := json.NewDecoder(&bodyReader{data: []byte(document), label: c.b}).Decode(&object); err != nil {
			t.Fatal(err)
		}
		list, _ := object["list"].([]any)
		deep, _ := object["deep"].(map[string]any)
		if len(list) != 2 || len(deep) != 1 {
			t.Fatalf("decoded %+v", object)
		}
		// Code of the application can be in a value of the map: the buffer of the decoder is memory that the
		// application can write.
		// With observed writes only, a value that the decoder stores through the type of the map has no range.
		// A value inside a list or an inner map is a copy of bytes with the unknown origin with the first
		// implementation of encoding/json; the second one makes each string with 1 function.
		for what, got := range map[string]any{"value of a map": object["name"], "element of a list": list[0], "value of an inner map": deep["key"]} {
			text, _ := got.(string)
			if text != name {
				t.Fatalf("%s: %q", what, got)
			}
			other := "?"
			if what == "value of a map" || !firstJSON() {
				other = "."
			}
			c.expectString(what, text, c.trusted(len(name), other))
		}
		escaped, _ := list[1].(string)
		c.expectString("escaped element", escaped, c.trusted(len("b\tc"), "."))

		var top any
		if err := json.NewDecoder(&bodyReader{data: []byte(`"` + name + `"`), label: c.b}).Decode(&top); err != nil || top != name {
			t.Fatalf("decoded %v: %v", top, err)
		}
		c.expectString("string with no static type", top.(string), c.trusted(len(name), "."))

		var texts []string
		if err := json.NewDecoder(&bodyReader{data: []byte(`["` + name + `","` + name + `"]`), label: c.b}).Decode(&texts); err != nil || len(texts) != 2 {
			t.Fatalf("decoded %v: %v", texts, err)
		}
		c.expectString("element of a slice of strings", texts[1], repeat("B", len(name)))
	})

	c.run("second document that starts in the first buffer", func(t *testing.T) {
		long := strings.Repeat("s", 900)
		body := &bodyReader{data: []byte(`{"name":"` + name + `"} {"name":"` + long + `"} {"name":"` + name + `"}`), label: c.b}
		decoder := json.NewDecoder(body)
		for i, want := range []string{name, long, name} {
			var value jsonDocument
			if err := decoder.Decode(&value); err != nil || value.Name != want {
				t.Fatalf("document %d: %.30q: %v", i, value.Name, err)
			}
			c.expectString("document "+string(rune('1'+i)), value.Name, repeat("B", len(want)))
		}
	})

	c.run("tokens with a byte of no request", func(t *testing.T) {
		document := `{"name":"request\tvalue","count":"\"12\"","pad":"` + name + `"}`
		for what, clean := range map[string]int{
			"escaped string":           strings.Index(document, "request") + 2,
			"escape of a string":       strings.Index(document, `\t`) + 1,
			"quote of a string":        strings.Index(document, `"request`),
			"string of a quoted value": strings.Index(document, "12"),
		} {
			for _, other := range []heapranges.Origin{0, c.b ^ 1<<41} {
				collectThenWaitForRangeStore(t)
				body := &bodyReader{data: []byte(document), label: c.b, cleanFrom: clean, clean: 1, other: other}
				var value jsonDocument
				if err := json.NewDecoder(body).Decode(&value); err != nil || value.Name != "request\tvalue" || value.Count != "12" {
					t.Fatalf("%s: decoded %+v: %v", what, value, err)
				}
				changed, kept := value.Name, value.Count
				if what == "string of a quoted value" {
					changed, kept = kept, changed
				}
				c.expectString(what+": value of the token", changed, repeat(".", len(changed)))
				// The decoder buffer is private, and so is the text of an escaped string of that buffer. The
				// decoder copies the text of a quoted value before it decodes it: with observed writes only, the
				// value has the source only when the compiler keeps that copy out of the heap.
				if mask := c.mask(kept); mask != repeat("B", len(kept)) && (!c.observedOnly || kept != value.Count || mask != repeat(".", len(kept))) {
					t.Errorf("%s: %s: other value: mask %s", c.name, what, mask)
				}
				c.expectString(what+": last value", value.Pad, repeat("B", len(name)))
			}
		}
	})

	c.run("other destination types", func(t *testing.T) {
		document := `{"number":12345,"text":"` + name + `","raw":"cmVxdWVzdA==","flag":true}`
		var plain struct {
			Number json.Number `json:"number"`
			Raw    []byte      `json:"raw"`
		}
		if err := json.NewDecoder(&bodyReader{data: []byte(document), label: c.b}).Decode(&plain); err != nil || plain.Number != "12345" || string(plain.Raw) != "request" {
			t.Fatalf("decoded %+v: %v", plain, err)
		}
		// In the second implementation of encoding/json, json.Number has an unmarshal method that gets the
		// decoder: the buffer is then memory that the application can write.
		number := "BBBBB"
		if !firstJSON() {
			number = c.trusted(5, "?")
		}
		c.expectString("number kept as text", string(plain.Number), number)
		c.expect("bytes of a base64 string", plain.Raw, repeat(".", 7))

		withMethod := struct {
			Text textValue `json:"text"`
		}{Text: textValue{fixture: c}}
		if err := json.NewDecoder(&bodyReader{data: []byte(document), label: c.b}).Decode(&withMethod); err != nil || withMethod.Text.text != name {
			t.Fatalf("decoded %+v: %v", withMethod.Text, err)
		}
		// The method gets a part of the buffer of the decoder, which is then memory that the application can write.
		other := "."
		if !firstJSON() {
			other = "?"
		}
		if want := c.trusted(len(name), other); withMethod.Text.mask != want {
			t.Errorf("%s: bytes that a method of the application gets: mask %s, want %s", c.name, withMethod.Text.mask, want)
		}
	})
}
