// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"runtime"
	"unsafe"
)

// Kind describes how the memory can be changed.
type Kind uint8

const (
	// Immutable memory is not writable by application code.
	Immutable Kind = iota
	// Private memory is writable only by instrumented code.
	Private
	// Exposed memory can be changed by application code.
	Exposed
	// Recorded is for Set only: the label keeps the kind that the object already has. An object with no record
	// is Exposed. A caller uses it to find the kind of an object, not to label data of a request.
	Recorded
)

type writeRange struct {
	offset   uint32
	length   uint32
	origin   uint64
	snapshot uint32
	marks    uint8
	flags    uint8
	_        [2]byte
}

var (
	_            [24 - unsafe.Sizeof(writeRange{})]byte
	_            [unsafe.Sizeof(writeRange{}) - 24]byte
	_            [0 - unsafe.Offsetof(writeRange{}.offset)]byte
	_            [unsafe.Offsetof(writeRange{}.offset) - 0]byte
	_            [4 - unsafe.Offsetof(writeRange{}.length)]byte
	_            [unsafe.Offsetof(writeRange{}.length) - 4]byte
	_            [8 - unsafe.Offsetof(writeRange{}.origin)]byte
	_            [unsafe.Offsetof(writeRange{}.origin) - 8]byte
	_            [16 - unsafe.Offsetof(writeRange{}.snapshot)]byte
	_            [unsafe.Offsetof(writeRange{}.snapshot) - 16]byte
	_            [20 - unsafe.Offsetof(writeRange{}.marks)]byte
	_            [unsafe.Offsetof(writeRange{}.marks) - 20]byte
	_            [21 - unsafe.Offsetof(writeRange{}.flags)]byte
	_            [unsafe.Offsetof(writeRange{}.flags) - 21]byte
	runtimeClear func(unsafe.Pointer, uintptr, unsafe.Pointer)
	runtimeMark  func(unsafe.Pointer, uintptr, uint8, unsafe.Pointer) bool
	runtimeSet   func(unsafe.Pointer, uintptr, Origin, Kind, unsafe.Pointer) uint8
	runtimeCopy  func(unsafe.Pointer, unsafe.Pointer, uintptr, Kind, Owner, unsafe.Pointer) bool
)

// SetResult reports whether the runtime published the requested label.
type SetResult uint8

const (
	// SetNothing means no label was published.
	SetNothing SetResult = iota
	// SetComplete means the full label was published.
	SetComplete
	// SetPartial means a label was published for only part of the range.
	SetPartial
)

// Set labels the requested range with an origin.
func Set(p unsafe.Pointer, n uintptr, origin Origin, kind Kind) bool {
	return SetLabel(p, n, origin, kind) == SetComplete
}

// SetLabel reports whether the label was published completely, partly, or not at all.
func SetLabel(p unsafe.Pointer, n uintptr, origin Origin, kind Kind) SetResult {
	if runtimeSet == nil {
		return SetNothing
	}
	var work [64]writeRange
	return SetResult(runtimeSet(noescape(p), n, origin, kind, noescape(unsafe.Pointer(&work[0])))) //nolint:gosec // The runtime uses scratch space only during the call.
}

// Copy propagates ranges after the bytes have been copied to dst.
func Copy(dst, src unsafe.Pointer, n uintptr, kind Kind, self Owner) bool {
	if runtimeCopy == nil {
		return false
	}
	var work [5][65]writeRange
	ok := runtimeCopy(noescape(dst), noescape(src), n, kind, self, noescape(unsafe.Pointer(&work[0][0]))) //nolint:gosec // The runtime uses scratch space only during the call.
	runtime.KeepAlive(dst)
	runtime.KeepAlive(src)
	return ok
}

// Clear removes labels from the requested range.
func Clear(p unsafe.Pointer, n uintptr) {
	if runtimeClear == nil {
		return
	}
	var work [64]writeRange
	runtimeClear(noescape(p), n, noescape(unsafe.Pointer(&work[0]))) //nolint:gosec // The runtime uses scratch space only during the call.
}

// Mark adds the mark bits to each range of the requested memory that has a
// known origin. It reports whether such a range has the marks after the call.
// When the marks cannot be written, the object loses its origins and marks.
func Mark(p unsafe.Pointer, n uintptr, marks uint8) bool {
	if runtimeMark == nil {
		return false
	}
	var work [64]writeRange
	return runtimeMark(noescape(p), n, marks, noescape(unsafe.Pointer(&work[0]))) //nolint:gosec // The runtime uses scratch space only during the call.
}
