// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unsafe"

	"github.com/lib/pq"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// privateBuffers: only instrumented code writes the buffer of a strings.Builder and the buffer of fmt, so both
// rules trust their labels.
func (s *sharedLabels) privateBuffers() {
	header := longValue("private-buffer-value")
	withHeader := request{target: "/", headers: map[string]string{"X-Value": header}}
	fromHeader := taintedPart{value: header, origin: constants.OriginHttpRequestHeader, name: "X-Value", source: header}
	for scenario, build := range map[string]func(value string) string{
		"kinds/builder": func(value string) string {
			var builder strings.Builder
			builder.WriteString("id-")
			builder.WriteString(value)
			return builder.String()
		},
		"kinds/fmt": func(value string) string { return fmt.Sprintf("id-%s", value) },
	} {
		name := s.name(scenario)
		s.director.serve(s.t, s.tr, name, withHeader, func(r *http.Request) { s.sink(r, build(r.Header.Get("X-Value"))) })
		s.check(func(sent []sentSpan) {
			checkFinding(s.t, name, spanOf(s.t, sent, name), constants.VulnerabilityTypeSqlInjection, queryPrefix+"id-"+header+querySuffix, fromHeader)
		})
	}
}

// transformedCopy: a transform of bytes that left memory that the application can write. The default rule
// compared the bytes when they left that memory, so it trusts the output. The other rule does not. After a
// write with no hook into that memory, no rule trusts the output.
func (s *sharedLabels) transformedCopy() {
	body := longValue("transformed-body")
	upper := strings.ToUpper(body)
	name := s.name("transformed/upper")
	s.director.serve(s.t, s.tr, name, post(body), func(r *http.Request) {
		result, err := io.ReadAll(r.Body)
		if err != nil {
			s.failed.add("%s: %v", r.Header.Get("X-Case"), err)
		}
		s.sink(r, strings.ToUpper(reportToString(result)))
	})
	s.check(func(sent []sentSpan) {
		span := spanOf(s.t, sent, name)
		if s.neverRule {
			checkNoFinding(s.t, name, span, constants.VulnerabilityTypeSqlInjection)
			return
		}
		checkFinding(s.t, name, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+upper+querySuffix,
			taintedPart{value: upper, origin: constants.OriginHttpRequestBody, source: body})
	})

	overwritten := s.name("transformed/upper-after-overwrite")
	s.director.serve(s.t, s.tr, overwritten, post(body), func(r *http.Request) {
		result, err := io.ReadAll(r.Body)
		if err != nil {
			s.failed.add("%s: %v", r.Header.Get("X-Case"), err)
		}
		copy(result, strings.Repeat("o", len(result)))
		s.sink(r, strings.ToUpper(reportToString(result)))
	})
	s.expectNoFinding(overwritten)
}

type sharedDocument struct {
	Name string `json:"name"`
}

// stepReader gives the destination of each read to the request body, as a reader of the application that adds
// no buffer does. The first reads have the sizes of the steps: a step of 0 reads nothing.
type stepReader struct {
	body  io.Reader
	steps []int
	// before runs before each read.
	before func(read int)
	// after runs after each read of the body, with the bytes that the body wrote.
	after func(read int, written []byte)
	reads int
}

func (r *stepReader) Read(p []byte) (int, error) {
	if r.before != nil {
		r.before(r.reads)
	}
	read := r.reads
	r.reads++
	n, err := 0, error(nil)
	if len(r.steps) == 0 {
		n, err = r.body.Read(p)
	} else {
		size := r.steps[0]
		r.steps = r.steps[1:]
		if size == 0 {
			return 0, nil
		}
		n, err = io.ReadFull(r.body, p[:min(len(p), size)])
	}
	if r.after != nil {
		r.after(read, p[:n])
	}
	return n, err
}

// expectDecoded checks the finding of a value that a decoder made from a part of the body. trusted says
// whether the rule of this run trusts the label.
func (s *sharedLabels) expectDecoded(name, value, body string, trusted bool) {
	s.check(func(sent []sentSpan) {
		span := spanOf(s.t, sent, name)
		if !trusted {
			checkNoFinding(s.t, name, span, constants.VulnerabilityTypeSqlInjection)
			return
		}
		checkFinding(s.t, name, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+value+querySuffix,
			taintedPart{value: value, origin: constants.OriginHttpRequestBody, source: body})
	})
}

// decoderBuffers: the buffer of a JSON decoder is memory that only instrumented code writes when its record
// was made with its array, and while no code of the application can get a part of it. Both rules then trust its
// labels. In the other cases its labels are those of memory that the application can write.
func (s *sharedLabels) decoderBuffers() {
	if jsonV2 {
		return
	}
	first, second := longValue("first-document"), longValue("second-document")
	one := `{"name":"` + second + `"}`
	// The second document starts at the end of the first one: the decoder then has no unread byte when it reads
	// again, and keeps its array.
	two := `{"name":"` + first + `"}` + one
	decode := func(r *http.Request, decoder *json.Decoder, destination any) {
		if err := decoder.Decode(destination); err != nil {
			s.failed.add("%s: decode: %v", r.Header.Get("X-Case"), err)
		}
	}

	direct := s.name("kinds/decoder")
	s.director.serve(s.t, s.tr, direct, post(one), func(r *http.Request) {
		var value sharedDocument
		decode(r, json.NewDecoder(r.Body), &value)
		s.sink(r, value.Name)
	})
	s.expectDecoded(direct, second, one, true)

	// The decoder reads the second document after the first one: it removes every label of its buffer, then
	// reads into the same array. The reader of the decoder is not the body: it gives the array to the body, and
	// it can change the bytes after the read of the body. So the labels of that read are those of memory that
	// the application can write, also when the array keeps its record.
	changed := strings.Repeat("c", len(second))
	for scenario, c := range map[string]struct {
		earlier func() any
		// after runs after the read of the second document.
		after func(written []byte)
		// value is the value of the second document that the handler gets.
		value string
	}{
		"private-record/kept": {earlier: func() any { return new(sharedDocument) }, value: second},
		// The reader replaces the value with other bytes of the same length: the request did not send them.
		"private-record/changed-by-the-reader": {earlier: func() any { return new(sharedDocument) }, value: changed, after: func(written []byte) {
			if at := bytes.Index(written, []byte(second)); at >= 0 {
				for i := range changed {
					written[at+i] = changed[i]
				}
			}
		}},
		// A decode into a value that can hold any type can run code of the application with a part of the
		// buffer: the array is memory that the application can write from then on.
		"private-record/given-to-the-application": {earlier: func() any { return new(map[string]any) }, value: second},
	} {
		name := s.name(scenario)
		s.director.serve(s.t, s.tr, name, post(two), func(r *http.Request) {
			reader := &stepReader{body: r.Body, steps: []int{len(two) - len(one)}}
			if c.after != nil {
				reader.after = func(read int, written []byte) {
					if read == 1 {
						c.after(written)
					}
				}
			}
			decoder := json.NewDecoder(reader)
			decode(r, decoder, c.earlier())
			var value sharedDocument
			decode(r, decoder, &value)
			if value.Name != c.value {
				s.failed.add("%s: the second document has the value %q, want %q", r.Header.Get("X-Case"), value.Name, c.value)
			}
			s.sink(r, value.Name)
		})
		if c.after != nil {
			s.expectNoFinding(name)
			continue
		}
		s.expectDecoded(name, second, two, !s.neverRule)
	}

	// The runtime has no free record when the decoder allocates its array: the array gets no record, and a
	// later read, with free records, does not give it one.
	late := s.name("private-record/no-record-at-allocation")
	s.director.serve(s.t, s.tr, late, post(one), func(r *http.Request) {
		var restore func()
		reader := &stepReader{body: r.Body, steps: []int{0}, before: func(read int) {
			switch read {
			case 0:
				restore = s.noFreeRecord()
			case 1:
				restore()
			}
		}}
		var value sharedDocument
		decode(r, json.NewDecoder(reader), &value)
		s.sink(r, value.Name)
	})
	s.expectDecoded(late, second, one, !s.neverRule)
}

// markedBuffer keeps the buffer of failedUpdateDropsMark on the heap.
var markedBuffer *bytes.Buffer

// failedUpdateDropsMark: a buffer has the label of a value that a SQL sanitizer made safe. A copy with a hook
// then writes other bytes into it when the runtime has no free record. The buffer keeps no source, and no mark
// of the sanitizer.
func (s *sharedLabels) failedUpdateDropsMark() {
	// The second value is shorter: a copy that works leaves the label, with its mark, on the bytes after it.
	first, second := sizedValue("marked-value", 72), sizedValue("unmarked-value", 24)
	name := s.name("no-record/marked-buffer")
	withHeaders := request{target: "/", headers: map[string]string{"X-Value": first, "X-Other": second}}
	s.director.serve(s.t, s.tr, name, withHeaders, func(r *http.Request) {
		buffer := bytes.NewBuffer(make([]byte, 0, 200))
		// A buffer on the stack has no label.
		markedBuffer = buffer
		buffer.WriteString(pq.QuoteLiteral(r.Header.Get("X-Value")))
		array := buffer.Bytes()[:cap(buffer.Bytes())]
		start := unsafe.Pointer(unsafe.SliceData(array)) //nolint:gosec // The buffer stays live through the calls.
		marked := false
		for _, label := range heapranges.Ranges(start, uintptr(len(array)), nil) {
			marked = marked || label.Marks&heapranges.SQLInjectionMark != 0
		}
		// The rule that never trusts writable bytes hides the marks of the label.
		if !marked && !s.neverRule {
			s.failed.add("%s: the buffer has no mark of the sanitizer", r.Header.Get("X-Case"))
		}
		buffer.Reset()
		restore := s.noFreeRecord()
		buffer.WriteString(r.Header.Get("X-Other"))
		restore()
		for _, label := range heapranges.Ranges(start, uintptr(len(array)), nil) {
			if label.Marks != 0 {
				s.failed.add("%s: the range %+v keeps a mark", r.Header.Get("X-Case"), label)
			}
		}
		if ownedRange(start, len(array), heapranges.GoroutineOwner()) {
			s.failed.add("%s: the buffer has a label that the request trusts", r.Header.Get("X-Case"))
		}
		s.sink(r, reportToString(buffer.Bytes()))
	})
	s.expectNoFinding(name)
}
