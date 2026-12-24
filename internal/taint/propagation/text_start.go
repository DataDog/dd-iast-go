// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"bytes"
	"io"
	"reflect"
	"strings"

	"github.com/DataDog/dd-iast-go/internal/instrumentation"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// stringsHookPoints and bytesHookPoints are the numbers of functions of each package that the rules hook.
const (
	stringsHookPoints = 8
	bytesHookPoints   = 12
)

// The hook of (*strings.Replacer).WriteString reads a bytes.Buffer: the bytes hooks start first.
func init() {
	if stringsWoven {
		telemetry.InstrumentedPropagation.Add(stringsHookPoints)
	}
	if bytesWoven {
		telemetry.InstrumentedPropagation.Add(bytesHookPoints)
	}
	knobs.StringsHookPoints, knobs.BytesHookPoints = stringsHookPoints, bytesHookPoints
	startBytes()
	startStrings()
}

// restart sets the forced failure of the next start checks, for tests: "layout" makes the layout check fail,
// "minor" gives an unsupported Go version, and another value makes the self-test of that hook fail.
func restart(failure string) {
	layoutFailure = failure == "layout"
	goVersion = runtimeVersion
	if failure == "minor" {
		goVersion = func() string { return "go1.25.0" }
	}
	probeFailure = ""
	if failure != "layout" && failure != "minor" {
		probeFailure = failure
	}
}

// startText runs the start checks of the wrappers of 1 package: the Go version is a supported one, the fields
// are the expected ones, and the self-test passes. It reports the failure with 1 log line and 1 count.
func startText(pkg, structure string, layout func() bool, setReady func(bool), probe func() string) {
	reason := ""
	if !supportedMinor() {
		reason = "unsupported Go version " + goVersion()
	} else if !layout() {
		reason = "the fields of " + structure + " changed"
	} else {
		setReady(true)
		if hook := probe(); hook != "" {
			setReady(false)
			reason = "self-test: the hook of " + hook + " does not work"
		}
	}
	if reason != "" {
		telemetry.HeapTaintProbeFailures.Add(1)
		instrumentation.Instance.Logger().Warn("%s taint propagation disabled: %s", pkg, reason)
	}
}

func startStrings() {
	if stringsWoven && heapranges.Enabled() {
		startText("strings", "strings.Builder", probeBuilderLayout, setStringsReady, probeStrings)
	}
}

func startBytes() {
	if bytesWoven && heapranges.Enabled() {
		startText("bytes", "bytes.Buffer", probeBufferLayout, setBytesReady, probeBytes)
	}
}

// probeBuilderLayout finds the buffer of a strings.Builder with reflect. It reports false when the field is
// missing or has another type: the wrappers must then stay off.
func probeBuilderLayout() (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if layoutFailure {
		return false
	}
	buf, found := fieldOf(reflect.TypeFor[strings.Builder](), "buf", reflect.Slice)
	if !found || !isBytes(buf.Type) {
		return false
	}
	builderBuf = buf.Offset
	return true
}

// probeBufferLayout is probeBuilderLayout for the storage and the read offset of a bytes.Buffer.
func probeBufferLayout() (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if layoutFailure {
		return false
	}
	buf, found := fieldOf(reflect.TypeFor[bytes.Buffer](), "buf", reflect.Slice)
	if !found || !isBytes(buf.Type) {
		return false
	}
	off, found := fieldOf(reflect.TypeFor[bytes.Buffer](), "off", reflect.Int)
	if !found {
		return false
	}
	bufferFields.buf, bufferFields.off = buf.Offset, off.Offset
	return true
}

// probeValue returns the labelled value of a self-test, and a function that removes its label.
func probeValue() ([]byte, func()) {
	value := []byte("taint \x00self-test")
	p := bytesData(value)
	if !heapranges.Set(p, uintptr(len(value)), probeOrigin, heapranges.Immutable) {
		return nil, func() {}
	}
	return value, func() { heapranges.Clear(p, uintptr(len(value))) }
}

// cleanReader gives clean bytes with a copy that has no hook.
type cleanReader struct{ left int }

func (r *cleanReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.left)
	for i := range p[:n] {
		p[i] = 'x'
	}
	r.left -= n
	return n, nil
}

// probeStrings checks each strings hook on a value that it labels. It returns the name of the first hook that
// does not work, or "" when all work.
func probeStrings() (hook string) {
	defer func() {
		if recover() != nil {
			hook = "strings (panic)"
		}
	}()
	value, forget := probeValue()
	if value == nil {
		return "strings (label)"
	}
	defer forget()
	size := len(value)
	text := bytesString(value)
	check := func(name string, ok bool) {
		if hook == "" && (probeFailure == name || !ok) {
			hook = name
		}
	}
	var b strings.Builder
	_, _ = b.WriteString(text)
	_ = b.WriteByte('|')
	_, _ = b.Write(value)
	_ = b.WriteByte('|')
	check("(*Builder).WriteString", covered(b.String(), 0, size))
	check("(*Builder).Write", covered(b.String(), size+1, 2*size+1))
	// The builder moves its content to a new array.
	b.Grow(4 * b.Len())
	check("(*Builder).grow", covered(b.String(), 0, size))
	upper := strings.ToUpper(text)
	check("ToUpper", covered(upper, 0, size))
	check("ToLower", covered(strings.ToLower(upper), 0, size))
	// The first rune changes: each byte of the result comes from the mapping function.
	mapped := strings.Map(func(r rune) rune {
		if r == 't' {
			return 'T'
		}
		return r
	}, text)
	check("Map", covered(mapped, 0, len(mapped)))
	// A replacement of 2 bytes selects an algorithm that builds its result with copies that have no hook.
	replacer := strings.NewReplacer("t", "TT")
	replaced := replacer.Replace(text)
	check("(*Replacer).Replace", covered(replaced, 0, len(replaced)))
	var written strings.Builder
	n, _ := replacer.WriteString(&written, text)
	check("(*Replacer).WriteString", n == len(replaced) && covered(written.String(), 0, n))
	return hook
}

// probeBytes checks each bytes hook on a value that it labels. It returns the name of the first hook that does
// not work, or "" when all work.
func probeBytes() (hook string) {
	defer func() {
		if recover() != nil {
			hook = "bytes (panic)"
		}
	}()
	value, forget := probeValue()
	if value == nil {
		return "bytes (label)"
	}
	defer forget()
	size := len(value)
	check := func(name string, ok bool) {
		if hook == "" && (probeFailure == name || !ok) {
			hook = name
		}
	}
	clean := func(b []byte) bool { return !heapranges.Any(bytesData(b), uintptr(len(b))) }
	var b bytes.Buffer
	_, _ = b.Write(value)
	_ = b.WriteByte('|')
	_, _ = b.WriteString(bytesString(value))
	_ = b.WriteByte('|')
	check("(*Buffer).Write", covered(bytesString(b.Bytes()), 0, size))
	check("(*Buffer).WriteString", covered(bytesString(b.Bytes()), size+1, 2*size+1))
	// The buffer moves its content to a new array.
	b.Grow(4 * b.Cap())
	check("(*Buffer).grow", covered(bytesString(b.Bytes()), 0, size))
	// The buffer writes these bytes one by one, in the place of the labelled bytes that it dropped.
	b.Truncate(size + 1)
	for range size {
		_ = b.WriteByte('x')
	}
	check("(*Buffer).Truncate", clean(b.Bytes()[size+1:]))
	b.Reset()
	for range size {
		_ = b.WriteByte('x')
	}
	check("(*Buffer).Reset", clean(b.Bytes()))
	// A reader writes clean bytes in the free room of a buffer, where a labelled value is.
	room := make([]byte, size, 1024)
	if !heapranges.Set(bytesData(room), uintptr(size), probeOrigin, heapranges.Immutable) {
		return "bytes (label)"
	}
	defer heapranges.Clear(bytesData(room), uintptr(size))
	_, _ = bytes.NewBuffer(room[:0]).ReadFrom(&cleanReader{left: size})
	check("(*Buffer).ReadFrom", clean(room))
	joined := bytesString(bytes.Join([][]byte{value, value}, []byte("|")))
	check("Join", covered(joined, 0, size) && covered(joined, size+1, 2*size+1))
	check("Repeat", covered(bytesString(bytes.Repeat(value, 3)), 0, 3*size))
	// The space is the byte 5 of the value.
	replaced := bytesString(bytes.ReplaceAll(value, []byte(" "), []byte("__")))
	check("Replace", covered(replaced, 0, 5) && covered(replaced, 7, size+1))
	upper := bytes.ToUpper(value)
	check("ToUpper", covered(bytesString(upper), 0, size))
	check("ToLower", covered(bytesString(bytes.ToLower(upper)), 0, size))
	mapped := bytes.Map(func(r rune) rune { return r }, value)
	check("Map", covered(bytesString(mapped), 0, len(mapped)))
	return hook
}
