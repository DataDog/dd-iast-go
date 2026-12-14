// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package sanitizers holds the targets of the hooks that recognize the output of a SQL sanitizer.
package sanitizers

import (
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// The tests replace these functions.
var (
	anyTaint   = heapranges.Any
	addMark    = heapranges.Mark
	copyRanges = heapranges.Copy
)

//go:linkname noescape runtime.noescape
//go:noescape
func noescape(unsafe.Pointer) unsafe.Pointer

// ready is the flag that the hooks load first: it is false when taint tracking is off.
var ready atomic.Bool

func init() {
	ready.Store(heapranges.Enabled())
}

// Enter reports whether the hook with the given bypass token wraps the current call. It returns false in the
// call that the wrapper itself makes to the original function. When it returns true, the next call of the
// hooked function on this goroutine runs the original function.
func Enter(token uint8) bool {
	if heapranges.TakeGoroutineToken(token) {
		return false
	}
	if !heapranges.Enabled() {
		// Taint tracking was on when this package started, so the circuit breaker stopped it.
		ready.Store(false)
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

func overlaps(a unsafe.Pointer, an int, b unsafe.Pointer, bn int) bool {
	if an == 0 || bn == 0 {
		return false
	}
	start, other := uintptr(a), uintptr(b)
	return start < other+uintptr(bn) && other < start+uintptr(an)
}

// mark gives the SQL injection mark to an output that is tainted. A copy of the output keeps the mark with its
// ranges. The caller checked that the output is not the memory of an input: a mark on it would mark raw data.
func mark(out unsafe.Pointer, n int) {
	// The hooks declare that their arguments do not escape, and the compiler cannot see through a function value.
	if p := noescape(out); n != 0 && anyTaint(p, uintptr(n)) {
		addMark(p, uintptr(n), heapranges.SQLInjectionMark)
	}
}

// SQLString marks out, the result of a SQL sanitizer for the input in.
func SQLString(in, out string) {
	p := unsafe.Pointer(unsafe.StringData(out))                                 //nolint:gosec // The string stays live through the call.
	if !overlaps(p, len(out), unsafe.Pointer(unsafe.StringData(in)), len(in)) { //nolint:gosec // The string stays live through the call.
		mark(p, len(out))
	}
}

// SQLStrings marks out, the result of a SQL sanitizer for the inputs in.
func SQLStrings(in []string, out string) {
	p := unsafe.Pointer(unsafe.StringData(out)) //nolint:gosec // The string stays live through the call.
	for _, part := range in {
		if overlaps(p, len(out), unsafe.Pointer(unsafe.StringData(part)), len(part)) { //nolint:gosec // The string stays live through the call.
			return
		}
	}
	mark(p, len(out))
}

// SQLEscaped marks out, the result of a SQL sanitizer for the input in, when the sanitizer returned no error.
//
// A sanitizer can return its input when it has nothing to change. A mark on that memory would mark the raw
// value, so SQLEscaped then returns a marked copy of a tainted output, and true: the hook returns this copy in
// place of the output. The copy is always new memory, never one of the arguments.
func SQLEscaped(in, out string, err error) (string, bool) {
	if err != nil || len(out) == 0 {
		return "", false
	}
	p := unsafe.Pointer(unsafe.StringData(out))                                 //nolint:gosec // The string stays live through the call.
	if !overlaps(p, len(out), unsafe.Pointer(unsafe.StringData(in)), len(in)) { //nolint:gosec // The string stays live through the call.
		mark(p, len(out))
		return "", false
	}
	n := uintptr(len(out))
	if !anyTaint(noescape(p), n) {
		return "", false
	}
	// A plain copy of the bytes: the ranges must come from the Copy below only.
	bytes := make([]byte, len(out))
	copy(bytes, out)
	q := unsafe.Pointer(unsafe.SliceData(bytes)) //nolint:gosec // The slice stays live through the call.
	if !copyRanges(q, noescape(p), n, heapranges.Immutable, heapranges.GoroutineOwner()) || !addMark(q, n, heapranges.SQLInjectionMark) {
		return "", false
	}
	return unsafe.String(unsafe.SliceData(bytes), len(bytes)), true //nolint:gosec // No other reference to the bytes exists.
}

// SQLBuffer marks appended, the bytes that a SQL sanitizer added to a buffer for the input in.
func SQLBuffer(in string, appended []byte) {
	p := unsafe.Pointer(unsafe.SliceData(appended))                                  //nolint:gosec // The slice stays live through the call.
	if !overlaps(p, len(appended), unsafe.Pointer(unsafe.StringData(in)), len(in)) { //nolint:gosec // The string stays live through the call.
		mark(p, len(appended))
	}
}
