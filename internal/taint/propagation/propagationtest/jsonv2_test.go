// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build goexperiment.jsonv2 && go1.27

package propagationtest

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// decoderWord returns the word that the decoder word of the goroutine has while the jsontext decoder of decoder
// reads the value of a Decode call.
func decoderWord(decoder *json.Decoder) uintptr {
	inner, _ := knobs.JSONDecoderBuffer(unsafe.Pointer(decoder)) //nolint:gosec // The decoder stays live through the call.
	return uintptr(inner) | 1
}

func decoderBuffer(decoder *json.Decoder) []byte {
	_, buffer := knobs.JSONDecoderBuffer(unsafe.Pointer(decoder)) //nolint:gosec // The decoder stays live through the call.
	return buffer
}

// watchedReader gives the reads of its inner reader, and keeps the decoder word that the goroutine has in each
// read. before, when it is not nil, runs in each read.
type watchedReader struct {
	inner  io.Reader
	words  []uintptr
	before func()
}

func (r *watchedReader) Read(p []byte) (int, error) {
	r.words = append(r.words, knobs.JSONDecoderWord())
	if r.before != nil {
		r.before()
	}
	return r.inner.Read(p)
}

// watchedValue keeps the decoder word that the goroutine has when the decoder calls its method. inside, when it
// is not nil, runs in the method.
type watchedValue struct {
	words  *[]uintptr
	inside func()
}

func (v *watchedValue) UnmarshalJSON([]byte) error {
	*v.words = append(*v.words, knobs.JSONDecoderWord())
	if v.inside != nil {
		v.inside()
	}
	return nil
}

// TestDecodeInternalCallToken checks the decoder word that (*json.Decoder).Decode puts on its goroutine. The
// call of ReadValue that Decode makes consumes the word before the decoder calls its reader, and only then
// does the decoder read into an array that only instrumented code writes.
func TestDecodeInternalCallToken(t *testing.T) {
	requireJSONBuild(t)
	bothTrustRules(t, func(c *readerCase) {
		requireJSONHooks(t)
		const name = "request-value"
		document := `{"name":"` + name + `","pad":"` + strings.Repeat("p", 300) + `"}`
		body := func() *bodyReader { return &bodyReader{data: []byte(document), label: c.b, size: 100} }
		if word := knobs.JSONDecoderWord(); word != 0 {
			t.Fatalf("the goroutine has the decoder word %#x before the checks", word)
		}

		c.run("the reader and the methods run after the word is consumed", func(t *testing.T) {
			reader := &watchedReader{inner: body()}
			decoder := json.NewDecoder(reader)
			var methodWords []uintptr
			value := struct {
				Name string       `json:"name"`
				Pad  watchedValue `json:"pad"`
			}{Pad: watchedValue{words: &methodWords}}
			if err := decoder.Decode(&value); err != nil || value.Name != name {
				t.Fatalf("decoded %q: %v", value.Name, err)
			}
			if len(reader.words) < 3 || len(methodWords) != 1 {
				t.Fatalf("%d reads and %d method calls", len(reader.words), len(methodWords))
			}
			for i, word := range reader.words {
				if word != decoderWord(decoder) {
					t.Errorf("%s: read %d: decoder word %#x, want %#x", c.name, i, word, decoderWord(decoder))
				}
			}
			if methodWords[0] != 0 || knobs.JSONDecoderWord() != 0 {
				t.Errorf("%s: decoder word %#x in the method and %#x after Decode, want 0", c.name, methodWords[0], knobs.JSONDecoderWord())
			}
		})

		c.run("a panic of the reader", func(t *testing.T) {
			source := body()
			reads := 0
			reader := &watchedReader{inner: source, before: func() {
				if reads++; reads == 2 {
					panic("the reader panics")
				}
			}}
			decoder := json.NewDecoder(reader)
			recovered := func() (recovered any) {
				defer func() { recovered = recover() }()
				var value jsonDocument
				return decoder.Decode(&value)
			}()
			if recovered != "the reader panics" {
				t.Fatalf("%s: Decode gave %v, want the panic of the reader", c.name, recovered)
			}
			if word := knobs.JSONDecoderWord(); word != 0 {
				t.Errorf("%s: decoder word %#x after the panic", c.name, word)
			}
			// A call of ReadValue that Decode does not make gives a part of the buffer to the application.
			direct := body()
			text := jsontext.NewDecoder(direct)
			value, err := text.ReadValue()
			if err != nil || len(value) != len(document) {
				t.Fatalf("%s: direct ReadValue: %d bytes: %v", c.name, len(value), err)
			}
			if direct.private != 0 || knobs.PrivateArray(value) {
				t.Errorf("%s: the buffer of a direct ReadValue is private (%d private reads)", c.name, direct.private)
			}
			c.expect("value of a direct ReadValue", value, repeat("B", len(value)))
		})

		c.run("a nested Decode", func(t *testing.T) {
			var nestedWords [][2]uintptr
			var nestedNames []string
			var privateReads int
			nested := func() {
				source := body()
				var value jsonDocument
				before := knobs.JSONDecoderWord()
				if err := json.NewDecoder(source).Decode(&value); err != nil {
					t.Errorf("%s: nested Decode: %v", c.name, err)
				}
				nestedWords = append(nestedWords, [2]uintptr{before, knobs.JSONDecoderWord()})
				nestedNames = append(nestedNames, value.Name)
				privateReads += source.private
			}
			source := body()
			reads := 0
			reader := &watchedReader{inner: source, before: func() {
				if reads++; reads == 2 {
					nested()
				}
			}}
			decoder := json.NewDecoder(reader)
			var methodWords []uintptr
			value := struct {
				Name string       `json:"name"`
				Pad  watchedValue `json:"pad"`
			}{Pad: watchedValue{words: &methodWords, inside: nested}}
			if err := decoder.Decode(&value); err != nil || value.Name != name {
				t.Fatalf("decoded %q: %v", value.Name, err)
			}
			want := [][2]uintptr{{decoderWord(decoder), decoderWord(decoder)}, {0, 0}}
			if len(nestedWords) != 2 || nestedWords[0] != want[0] || nestedWords[1] != want[1] {
				t.Errorf("%s: decoder words before and after each nested Decode: %#x, want %#x", c.name, nestedWords, want)
			}
			// The first nested Decode runs in the read of the outer decoder: the goroutine already expects 1 read
			// into an array that only instrumented code writes, so the nested read has the labels of memory that
			// the application can write. The second one runs in a method: its decoder reads into its own array.
			if privateReads == 0 {
				t.Errorf("%s: no read of a nested decoder had the private kind", c.name)
			}
			c.expectString("value of the Decode in the reader", nestedNames[0], c.trusted(len(name), "."))
			c.expectString("value of the Decode in the method", nestedNames[1], repeat("B", len(name)))
			// The destination of the outer Decode has a method: its buffer is memory that the application can write.
			c.expectString("value of the outer Decode", value.Name, c.trusted(len(name), "."))
			if word := knobs.JSONDecoderWord(); word != 0 {
				t.Errorf("%s: decoder word %#x after Decode", c.name, word)
			}
		})

		c.run("a goroutine that ends with a decoder word", func(t *testing.T) {
			// The goroutines have the request of the test: a goroutine with no request has no decoder word.
			owner := heapranges.GoroutineOwner()
			defer knobs.ForgetJSONDecoderWords()
			words := make(chan uintptr)
			go func() {
				heapranges.SetGoroutineOwner(owner)
				knobs.SetJSONDecoderWord(0x1235)
				words <- knobs.JSONDecoderWord()
			}()
			if word := <-words; word != 0x1235 {
				t.Fatalf("%s: the goroutine has the decoder word %#x, want 0x1235", c.name, word)
			}
			// A new goroutine gets the structure of one that ended.
			for range 200 {
				go func() {
					heapranges.SetGoroutineOwner(owner)
					words <- knobs.JSONDecoderWord()
				}()
				if word := <-words; word != 0 {
					t.Fatalf("%s: a new goroutine has the decoder word %#x", c.name, word)
				}
			}
			if word := knobs.JSONDecoderWord(); word != 0 {
				t.Fatalf("%s: the goroutine of the test has the decoder word %#x", c.name, word)
			}
		})

		c.run("2 goroutines of 1 request", func(t *testing.T) {
			// 1 goroutine of a request holds the decoder word at a time. A Decode call on another goroutine of the
			// same request then reads into memory that the application can write.
			owner := heapranges.GoroutineOwner()
			held := knobs.SetJSONDecoderWord(0x1235)
			defer knobs.SetJSONDecoderWord(held)
			type result struct {
				name    string
				private int
				word    uintptr
			}
			results := make(chan result)
			go func() {
				heapranges.SetGoroutineOwner(owner)
				source := body()
				var value jsonDocument
				if err := json.NewDecoder(source).Decode(&value); err != nil {
					t.Errorf("%s: %v", c.name, err)
				}
				results <- result{value.Name, source.private, knobs.JSONDecoderWord()}
			}()
			got := <-results
			if got.private != 0 || got.word != 0 || knobs.JSONDecoderWord() != 0x1235 {
				t.Errorf("%s: %d private reads and the word %#x on the other goroutine; the word %#x on this one", c.name, got.private, got.word, knobs.JSONDecoderWord())
			}
			c.expectString("value of the other goroutine", got.name, c.trusted(len(name), "."))
		})

		c.run("a hook of the decoder that is off", func(t *testing.T) {
			defer knobs.SetJSONV2HooksOff()
			for _, hook := range []string{"", "(*Decoder).Decode", "jsontext.(*Decoder).ReadValue", "jsontext.(*decoderState).fetch",
				"v2.Unmarshal", "jsontext.(*Decoder).UnreadBuffer"} {
				knobs.SetJSONV2HooksOff(hook)
				source := body()
				decoder := json.NewDecoder(source)
				var value jsonDocument
				if err := decoder.Decode(&value); err != nil || value.Name != name {
					t.Fatalf("%s: hook %q off: decoded %q: %v", c.name, hook, value.Name, err)
				}
				private := source.private != 0 || knobs.PrivateArray(decoderBuffer(decoder))
				if private != (hook == "") {
					t.Errorf("%s: hook %q off: private buffer: %v (%d private reads)", c.name, hook, private, source.private)
				}
				if hook == "" {
					c.expectString("value with all the hooks", value.Name, repeat("B", len(name)))
				}
			}
		})
	})
}

// partsReader gives its data in reads of any size, and labels the bytes of its labelled parts with the kind of
// memory that the application can write.
type partsReader struct {
	data     []byte
	labelled []bool
	label    heapranges.Origin
	off      int
}

func (r *partsReader) add(text string, labelled bool) {
	r.data = append(r.data, text...)
	for range len(text) {
		r.labelled = append(r.labelled, labelled)
	}
}

func (r *partsReader) Read(p []byte) (int, error) {
	if r.off == len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.off:])
	start := bytesData(p)
	heapranges.Clear(start, uintptr(n))
	for i := 0; i < n; {
		end := i + 1
		for end < n && r.labelled[r.off+end] == r.labelled[r.off+i] {
			end++
		}
		if r.labelled[r.off+i] {
			heapranges.SetLabel(unsafe.Add(start, i), uintptr(end-i), r.label, heapranges.Exposed)
		}
		i = end
	}
	r.off += n
	return n, nil
}

// TestJSONV2Ranges checks the ranges of the values that the second implementation of encoding/json decodes
// through its own functions, which the application can call with its own decoder.
func TestJSONV2Ranges(t *testing.T) {
	requireJSONBuild(t)
	bothTrustRules(t, func(c *readerCase) {
		requireJSONHooks(t)
		const name = "request-value"
		pad := strings.Repeat("p", 700)
		document := `{"name":"` + name + `","escaped":"a\tbé\"c","pad":"` + pad + `"}`
		// The buffer of a decoder of the application is memory that the application can write.
		check := func(what string, value jsonDocument) {
			t.Helper()
			if value.Name != name || value.Escaped != "a\tbé\"c" || value.Pad != pad {
				t.Fatalf("%s: %s: decoded %+v", c.name, what, value)
			}
			c.expectString(what+": plain string", value.Name, c.trusted(len(name), "."))
			c.expectString(what+": escaped string", value.Escaped, c.trusted(len(value.Escaped), "."))
			c.expectString(what+": long string", value.Pad, c.trusted(len(pad), "."))
		}

		c.run("UnmarshalRead moves the bytes to larger arrays", func(t *testing.T) {
			source := &bodyReader{data: []byte(document), label: c.b, size: 90}
			var value jsonDocument
			if err := jsonv2.UnmarshalRead(source, &value); err != nil {
				t.Fatal(err)
			}
			if source.private != 0 {
				t.Errorf("%s: %d reads had the private kind", c.name, source.private)
			}
			check("UnmarshalRead", value)
		})

		c.run("UnmarshalDecode moves the unread bytes to the start of the buffer", func(t *testing.T) {
			source := &bodyReader{data: []byte(strings.Repeat(document+"\n", 12)), label: c.b, size: 500}
			decoder := jsontext.NewDecoder(source)
			for i := range 12 {
				var value jsonDocument
				if err := jsonv2.UnmarshalDecode(decoder, &value); err != nil {
					t.Fatalf("document %d: %v", i, err)
				}
				check("document "+string(rune('a'+i)), value)
			}
		})

		c.run("a decoder on a bytes.Buffer reads the content in place", func(t *testing.T) {
			data := c.labelledBytes(document)
			var value jsonDocument
			if err := jsonv2.UnmarshalRead(bytes.NewBuffer(data), &value); err != nil {
				t.Fatal(err)
			}
			check("bytes.Buffer", value)
			c.expect("the content keeps its labels", data, repeat("B", len(data)))
		})

		c.run("a string with a byte of no request", func(t *testing.T) {
			at := strings.Index(document, `\t`)
			source := &bodyReader{data: []byte(document), label: c.b, cleanFrom: at, clean: 1}
			var value jsonDocument
			if err := jsonv2.UnmarshalRead(source, &value); err != nil {
				t.Fatal(err)
			}
			c.expectString("escaped string", value.Escaped, repeat(".", len(value.Escaped)))
			c.expectString("other string", value.Name, c.trusted(len(name), "."))
		})

		c.run("keys of an object", func(t *testing.T) {
			const key = "key-of-the-object-0123456789"
			object := `{"` + key + `":"value"}`
			at := strings.Index(object, key)
			// The first 8 bytes of the key have no label, the label of another request, or the label of the request.
			keyOf := func(destination any, other heapranges.Origin) string {
				source := &bodyReader{data: []byte(object), label: c.b, cleanFrom: at, clean: 8, other: other}
				if err := jsonv2.UnmarshalRead(source, destination); err != nil {
					t.Fatal(err)
				}
				switch decoded := destination.(type) {
				case *map[string]string:
					for name := range *decoded {
						return name
					}
				case *any:
					inner, _ := (*decoded).(map[string]any)
					for name := range inner {
						return name
					}
				}
				t.Fatalf("%s: decoded %v", c.name, destination)
				return ""
			}
			// The decoder makes the key of an object with no static type with a conversion that keeps the range
			// of each byte: the key must follow the rule of the other strings.
			for what, destination := range map[string]func() any{
				"map of strings":             func() any { return new(map[string]string) },
				"object with no static type": func() any { return new(any) },
			} {
				c.expectString(what+": key with bytes of no request", keyOf(destination(), 0), repeat(".", len(key)))
				c.expectString(what+": key with bytes of 2 requests", keyOf(destination(), c.b^1<<41), repeat(".", len(key)))
				c.expectString(what+": key of the request", keyOf(destination(), c.b), c.trusted(len(key), "."))
			}
		})

		c.run("equal strings of 1 decoder", func(t *testing.T) {
			// The decoder keeps the strings that it made, and gives them again for an equal text.
			const text = "same-text-of-each-value"
			token := `"` + text + `"`
			for _, order := range [][]string{{"B", ".", "B", "."}, {".", "B", ".", "B"}, {"B", "part", "B", "part"}, {"part", "B", "B", "part"}} {
				source := &partsReader{label: c.b}
				for _, origin := range order {
					switch origin {
					case "B":
						source.add(token, true)
					case ".":
						source.add(token, false)
					default:
						source.add(token[:8], true)
						source.add(token[8:11], false)
						source.add(token[11:], true)
					}
				}
				decoder := jsontext.NewDecoder(source)
				values := make([]string, len(order))
				for i := range order {
					var value any
					if err := jsonv2.UnmarshalDecode(decoder, &value); err != nil || value != text {
						t.Fatalf("%s: value %d of %v: %v: %v", c.name, i, order, value, err)
					}
					values[i], _ = value.(string)
				}
				// Each string is checked after the decoder made all of them: a later value does not change an earlier one.
				for i, origin := range order {
					want := repeat(".", len(text))
					if origin == "B" {
						want = c.trusted(len(text), ".")
					}
					if mask := c.mask(values[i]); mask != want {
						t.Errorf("%s: value %d of %v: mask %s, want %s", c.name, i, order, mask, want)
					}
				}
			}
		})

		c.run("equal strings in the buffer of a json.Decoder", func(t *testing.T) {
			const text = "same-text-of-each-element"
			body := `["` + text + `","` + text + `","` + text + `"]`
			second := strings.Index(body, text+`","`+text+`"]`)
			source := &bodyReader{data: []byte(body), label: c.b, cleanFrom: second, clean: len(text)}
			var values []string
			if err := json.NewDecoder(source).Decode(&values); err != nil || len(values) != 3 {
				t.Fatalf("decoded %v: %v", values, err)
			}
			// Only the decoder writes its buffer: both trust rules accept the labels.
			for i, want := range []string{"B", ".", "B"} {
				c.expectString("element "+string(rune('1'+i)), values[i], repeat(want, len(text)))
			}
		})
	})
}

type (
	streamMethod      struct{ Text string }
	streamValueMethod struct{ Text string }
)

func (*streamMethod) UnmarshalJSONFrom(decoder *jsontext.Decoder) error { return decoder.SkipValue() }
func (streamValueMethod) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	return decoder.SkipValue()
}

func init() {
	moreDestinationTypeChecks = func(t *testing.T) {
		for _, check := range []struct {
			name        string
			destination any
		}{
			{"method that gets the decoder, on a pointer receiver", new(streamMethod)},
			{"method that gets the decoder, on a value receiver", new(streamValueMethod)},
			{"method that gets the decoder, on a field", new(struct{ Field []streamMethod })},
			{"method that gets the decoder, on a map value", new(map[string]*streamValueMethod)},
		} {
			if answer, _ := knobs.MayRunCode(check.destination); !answer {
				t.Errorf("%s: no code of the application can run", check.name)
			}
		}

		// Unmarshal functions in the options are code of the application. The answer for the destination type
		// does not depend on them: each call checks its options.
		type plain struct{ Name string }
		calls := 0
		functions := jsonv2.WithUnmarshalers(jsonv2.UnmarshalFunc(func(_ []byte, value *string) error {
			calls++
			*value = "from the function"
			return nil
		}))
		for i, withFunctions := range []bool{false, true, false, true} {
			input := []byte(`{"Name":"a value of the document 0123456789"}`)
			kept = append(kept, input)
			knobs.KeepPrivate(input)
			if !knobs.PrivateArray(input) {
				t.Fatalf("call %d: the input has no private record", i)
			}
			var value plain
			var err error
			if withFunctions {
				err = jsonv2.Unmarshal(input, &value, functions)
			} else {
				err = jsonv2.Unmarshal(input, &value)
			}
			if err != nil || (value.Name == "from the function") != withFunctions {
				t.Fatalf("call %d: decoded %+v: %v", i, value, err)
			}
			if private := knobs.PrivateArray(input); private == withFunctions {
				t.Errorf("call %d, unmarshal functions: %v: the input is private: %v", i, withFunctions, private)
			}
		}
		if answer, cached := knobs.MayRunCode(new(plain)); answer || !cached || calls != 2 {
			t.Errorf("answer %v for the destination type (from the table: %v), %d calls of the function", answer, cached, calls)
		}
	}
}
