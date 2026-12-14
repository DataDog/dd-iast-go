// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sanitizers

import (
	"errors"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

type markCall struct {
	p     unsafe.Pointer
	n     uintptr
	marks uint8
}

// stubRuntime replaces the taint store: tainted tells whether an output has taint, and the result lists the
// marks that the hooks ask for.
func stubRuntime(t *testing.T, tainted bool) *[]markCall {
	t.Helper()
	oldAny, oldMark, oldCopy := anyTaint, addMark, copyRanges
	t.Cleanup(func() { anyTaint, addMark, copyRanges = oldAny, oldMark, oldCopy })
	copyRanges = func(unsafe.Pointer, unsafe.Pointer, uintptr, heapranges.Kind, heapranges.Owner) bool { return true }
	var calls []markCall
	anyTaint = func(unsafe.Pointer, uintptr) bool { return tainted }
	addMark = func(p unsafe.Pointer, n uintptr, marks uint8) bool {
		calls = append(calls, markCall{p, n, marks})
		return true
	}
	return &calls
}

func stringData(s string) unsafe.Pointer {
	return unsafe.Pointer(unsafe.StringData(s)) //nolint:gosec // The test keeps the string live.
}

func TestOverlaps(t *testing.T) {
	memory := []byte("0123456789abcdef")
	at := func(offset int) unsafe.Pointer { return unsafe.Pointer(&memory[offset]) } //nolint:gosec // The test keeps the slice live.
	other := []byte("0123456789abcdef")
	for _, c := range []struct {
		name   string
		a      unsafe.Pointer
		an     int
		b      unsafe.Pointer
		bn     int
		expect bool
	}{
		{"same", at(0), 8, at(0), 8, true},
		{"inside", at(0), 16, at(4), 4, true},
		{"around", at(4), 4, at(0), 16, true},
		{"partial", at(0), 8, at(7), 8, true},
		{"adjacent", at(0), 8, at(8), 8, false},
		{"adjacent-reversed", at(8), 8, at(0), 8, false},
		{"separate", at(0), 16, unsafe.Pointer(&other[0]), 16, false}, //nolint:gosec // The test keeps the slice live.
		{"empty-first", at(4), 0, at(0), 16, false},
		{"empty-second", at(0), 16, at(4), 0, false},
	} {
		if got := overlaps(c.a, c.an, c.b, c.bn); got != c.expect {
			t.Errorf("%s: overlaps = %v, want %v", c.name, got, c.expect)
		}
	}
}

func TestOutputGetsTheMark(t *testing.T) {
	in, out := string([]byte("input")), string([]byte(`"input"`))
	appended := []byte(`"input"`)
	want := func(p unsafe.Pointer, n int) []markCall {
		return []markCall{{p, uintptr(n), heapranges.SQLInjectionMark}}
	}
	for _, c := range []struct {
		name string
		call func()
		want []markCall
	}{
		{"string", func() { SQLString(in, out) }, want(stringData(out), len(out))},
		{"strings", func() { SQLStrings([]string{"clean", in}, out) }, want(stringData(out), len(out))},
		{"strings-with-no-input", func() { SQLStrings(nil, out) }, want(stringData(out), len(out))},
		{"escaped", func() {
			if replaced, ok := SQLEscaped(in, out, nil); ok || replaced != "" {
				t.Errorf("SQLEscaped replaced a new output with %q", replaced)
			}
		}, want(stringData(out), len(out))},
		{"buffer", func() { SQLBuffer(in, appended) }, want(unsafe.Pointer(&appended[0]), len(appended))}, //nolint:gosec // The test keeps the slice live.
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := stubRuntime(t, true)
			c.call()
			if len(*calls) != 1 || (*calls)[0] != c.want[0] {
				t.Fatalf("marks %+v, want %+v", *calls, c.want)
			}
		})
	}
}

func TestNoMark(t *testing.T) {
	in, out := string([]byte("input-of-the-sanitizer")), string([]byte(`"output"`))
	bytes := []byte("input-of-the-sanitizer")
	alias := unsafe.String(&bytes[0], len(bytes)) //nolint:gosec // The test keeps the slice live.
	for _, c := range []struct {
		name    string
		tainted bool
		call    func()
	}{
		{"output-is-the-input", true, func() { SQLString(in, in) }},
		{"output-is-a-part-of-the-input", true, func() { SQLString(in, in[3:9]) }},
		{"input-is-a-part-of-the-output", true, func() { SQLString(in[3:9], in) }},
		{"escaped-with-an-error", true, func() {
			if replaced, ok := SQLEscaped(in, out, errors.New("failed")); ok || replaced != "" {
				t.Errorf("SQLEscaped replaced the output of a failed call with %q", replaced)
			}
		}},
		{"output-is-one-of-the-inputs", true, func() { SQLStrings([]string{"clean", in}, in) }},
		{"appended-bytes-are-the-input", true, func() { SQLBuffer(alias, bytes[2:]) }},
		{"empty-output", true, func() { SQLString(in, "") }},
		{"no-appended-bytes", true, func() { SQLBuffer(in, nil) }},
		{"output-with-no-taint", false, func() { SQLString(in, out) }},
		{"strings-output-with-no-taint", false, func() { SQLStrings([]string{in}, out) }},
		{"escaped-output-with-no-taint", false, func() { SQLEscaped(in, out, nil) }},
		{"escaped-clean-output-is-the-input", false, func() {
			if replaced, ok := SQLEscaped(in, in, nil); ok || replaced != "" {
				t.Errorf("SQLEscaped replaced a clean output with %q", replaced)
			}
		}},
		{"escaped-empty-output", true, func() { SQLEscaped("", "", nil) }},
		{"appended-bytes-with-no-taint", false, func() { SQLBuffer(in, []byte(out)) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := stubRuntime(t, c.tainted)
			c.call()
			if len(*calls) != 0 {
				t.Fatalf("marks %+v, want none", *calls)
			}
		})
	}
}

func TestEnterWhenOff(t *testing.T) {
	if heapranges.Enabled() {
		t.Skip("requires taint tracking off")
	}
	ready.Store(true)
	if Enter(120) {
		t.Fatal("Enter reported a wrapped call with taint tracking off")
	}
	if ready.Load() {
		t.Fatal("the hooks stay on with taint tracking off")
	}
}

// TestEscapedInputGetsAMarkedCopy checks the case of a sanitizer that returns its input: the hook gets a copy
// with the ranges of the input and the mark, and the input gets no mark.
func TestEscapedInputGetsAMarkedCopy(t *testing.T) {
	in := string([]byte("input-of-the-sanitizer"))
	type copyCall struct {
		dst, src unsafe.Pointer
		n        uintptr
		kind     heapranges.Kind
	}
	for _, c := range []struct {
		name                 string
		copyFails, markFails bool
	}{{"copy", false, false}, {"copy-of-ranges-fails", true, false}, {"mark-fails", false, true}} {
		t.Run(c.name, func(t *testing.T) {
			calls := stubRuntime(t, true)
			var copies []copyCall
			copyRanges = func(dst, src unsafe.Pointer, n uintptr, kind heapranges.Kind, _ heapranges.Owner) bool {
				copies = append(copies, copyCall{dst, src, n, kind})
				return !c.copyFails
			}
			if c.markFails {
				record := addMark
				addMark = func(p unsafe.Pointer, n uintptr, marks uint8) bool {
					record(p, n, marks)
					return false
				}
			}
			replaced, ok := SQLEscaped(in, in, nil)
			if len(copies) != 1 || copies[0].src != stringData(in) || copies[0].n != uintptr(len(in)) || copies[0].kind != heapranges.Immutable ||
				copies[0].dst == stringData(in) {
				t.Fatalf("range copies %+v", copies)
			}
			for _, call := range *calls {
				if call.p == stringData(in) || call.p != copies[0].dst || call.n != uintptr(len(in)) || call.marks != heapranges.SQLInjectionMark {
					t.Fatalf("mark %+v, want the copy at %p", call, copies[0].dst)
				}
			}
			if c.copyFails || c.markFails {
				if ok || replaced != "" || (c.copyFails && len(*calls) != 0) {
					t.Fatalf("after a failure: %q, %v, marks %+v", replaced, ok, *calls)
				}
				return
			}
			if !ok || replaced != in || stringData(replaced) != copies[0].dst || len(*calls) != 1 {
				t.Fatalf("copy %q, %v, marks %+v", replaced, ok, *calls)
			}
		})
	}
}
