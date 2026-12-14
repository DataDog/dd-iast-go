// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"bytes"
	"io"
	"strings"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// stringsReady mirrors the flag that the strings hooks read in the runtime.
var stringsReady atomic.Bool

// The declarations that the tools add to strings set this.
var stringsWoven bool

// builderBuf is the offset of the buffer in a strings.Builder. It is written before the strings hooks are
// turned on, and not after.
var builderBuf uintptr

func setStringsReady(ready bool) {
	stringsReady.Store(ready)
	heapranges.SetStringsReady(ready)
}

// EnterBuilder is EnterText for the hooks of the strings.Builder b. It also returns the array and the length of
// its buffer before the call.
func EnterBuilder(token uint8, b unsafe.Pointer) (unsafe.Pointer, int, bool) {
	if b == nil || !EnterText(token) {
		return nil, 0, false
	}
	return builderState(b)
}

// EnterBuilderGrow is EnterBuilder for the hook of the function that makes room in the buffer. It counts no
// propagation.
func EnterBuilderGrow(token uint8, b unsafe.Pointer) (unsafe.Pointer, int, bool) {
	if b == nil || !EnterFmt(token) {
		return nil, 0, false
	}
	return builderState(b)
}

func builderState(b unsafe.Pointer) (unsafe.Pointer, int, bool) {
	// The result is the array of the buffer, which is always on the heap: it must not look like a part of b to
	// the compiler, because the hook declares that b does not escape.
	buf := *(*[]byte)(unsafe.Add(noescape(b), builderBuf))
	return bytesData(buf), len(buf), true
}

// BuilderWrote runs after the strings.Builder b, which had n bytes, got the size bytes at src.
func BuilderWrote(b unsafe.Pointer, n int, src unsafe.Pointer, size int) {
	appended(*(*[]byte)(unsafe.Add(b, builderBuf)), n, src, size, heapranges.Private)
}

// BuilderGrew runs after the strings.Builder b, which had n bytes in the array at old, got more room. The
// builder copies its content to a new array with a copy that has no runtime hook.
func BuilderGrew(b, old unsafe.Pointer, n int) {
	buf := *(*[]byte)(unsafe.Add(b, builderBuf))
	array := bytesData(buf)
	if old == nil || n <= 0 || len(buf) != n || array == old || !heapranges.MayHaveTaint(old, uintptr(n)) {
		return
	}
	copyTextRanges(array, array, old, n, heapranges.Private, true)
}

// StringsCased runs after strings.ToUpper (or strings.ToLower) made result from s. Each output rune gets the
// range of its input rune.
func StringsCased(result, s string, upper bool) {
	if sameMemory(stringData(result), stringData(s), len(result), len(s)) {
		return
	}
	casedOutput(stringData(result), len(result), s, upper, heapranges.Private)
}

// StringsMapped runs after strings.Map made result from s. first is the number of the first call of the
// mapping function that returned another rune than its input, or a negative number. The bytes that the mapping
// function made get the unknown origin, also when s is clean: the function is application code, and it can
// return runes of any value.
func StringsMapped(result, s string, first int) {
	if len(result) == 0 || sameMemory(stringData(result), stringData(s), len(result), len(s)) {
		return
	}
	markCallbackOutput(result, s, first)
}

//go:noinline
func markCallbackOutput(result, s string, first int) {
	defer heapranges.Recover("strings: taint ranges of a mapped output")
	// strings.Map copied this prefix of s to the result: it keeps its ranges.
	prefix := copiedPrefix(s, first)
	if prefix >= len(s) || prefix > len(result) {
		prefix = 0
	}
	if prefix == len(result) {
		return
	}
	out := stringData(result)
	markUnknown(out, unsafe.Add(out, prefix), len(result)-prefix, heapranges.Private)
}

// tainted reports whether a byte of the size bytes at p has a range. A clean value never makes the output of a
// replacer unknown, also when a tainted value is near it in memory.
func tainted(p unsafe.Pointer, size int) bool {
	return size != 0 && heapranges.MayHaveTaint(p, uintptr(size)) && heapranges.Any(p, uintptr(size))
}

// StringsReplaced runs after a strings.Replacer made result from s. The result gets the unknown origin: the
// replacer does not tell which bytes of s it kept.
func StringsReplaced(result, s string) {
	out := stringData(result)
	if len(result) == 0 || sameMemory(out, stringData(s), len(result), len(s)) {
		return
	}
	if tainted(stringData(s), len(s)) || tainted(out, len(result)) {
		markUnknown(out, out, len(result), heapranges.Private)
	}
}

// ReplacerWrote runs after a strings.Replacer wrote the n bytes that it made from s to w. When w is a
// strings.Builder or a bytes.Buffer, these bytes get the unknown origin. The memory of another writer is not
// known.
func ReplacerWrote(w io.Writer, n int, s string) {
	if n <= 0 {
		return
	}
	var buf []byte
	kind := heapranges.Private
	switch w := w.(type) {
	case *strings.Builder:
		if w == nil || !stringsReady.Load() {
			return
		}
		buf = *(*[]byte)(unsafe.Add(unsafe.Pointer(w), builderBuf)) //nolint:gosec // The offset comes from the layout check.
	case *bytes.Buffer:
		if w == nil || !bytesReady.Load() {
			return
		}
		buf, kind = buffer{p: unsafe.Pointer(w)}.bytes(), heapranges.Exposed //nolint:gosec // The offsets come from the layout check.
	default:
		return
	}
	if n > len(buf) {
		return
	}
	array := bytesData(buf)
	out := unsafe.Add(array, len(buf)-n)
	if tainted(stringData(s), len(s)) || tainted(out, n) {
		markUnknown(array, out, n, kind)
	}
}

func init() {
	knobs.StringsReady = stringsReady.Load
	knobs.RestartStrings = func(failure string) {
		setStringsReady(false)
		restart(failure)
		startStrings()
	}
}
