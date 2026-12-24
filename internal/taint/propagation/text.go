// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// EnterText is EnterFmt for the hooks of strings and bytes. It counts the call as a propagation, before the
// original function runs: a call that panics has its count too.
func EnterText(token uint8) bool {
	if !EnterFmt(token) {
		return false
	}
	executed()
	return true
}

// executed counts 1 call of a hooked function of strings or bytes as a propagation, in a request that is
// analyzed. A hook calls it before the original function runs. The functions that only make room in a buffer
// are a step of a write: they have no count.
func executed() {
	if heapranges.GoroutineOwner() != heapranges.NoOwner && heapranges.Enabled() {
		telemetry.ExecutedPropagation.Add(1)
	}
}

// sameMemory reports whether 2 values of size bytes start at the same address: the function returned its input.
func sameMemory(result, input unsafe.Pointer, resultSize, inputSize int) bool {
	return result == input && resultSize == inputSize
}

// appended gives the size bytes that a write added after the first n bytes of buf the ranges of the bytes at
// src. A write of clean bytes removes the ranges that the memory had.
func appended(buf []byte, n int, src unsafe.Pointer, size int, kind heapranges.Kind) {
	if size <= 0 || n < 0 || len(buf)-n != size {
		return
	}
	array := bytesData(buf)
	dst := unsafe.Add(array, n)
	tainted := heapranges.MayHaveTaint(src, uintptr(size))
	if tainted || heapranges.MayHaveTaint(dst, uintptr(size)) {
		copyTextRanges(array, dst, src, size, kind, tainted)
	}
}

// copyTextRanges gives the size bytes at dst, in the buffer that starts at array, the ranges of the bytes at src.
//
//go:noinline
func copyTextRanges(array, dst, src unsafe.Pointer, size int, kind heapranges.Kind, tainted bool) {
	defer heapranges.Recover("text: copy of the taint ranges")
	if tainted && kind == heapranges.Private {
		keepPrivate(array)
	}
	heapranges.Copy(dst, src, uintptr(size), kind, heapranges.GoroutineOwner())
}

//go:noinline
func clearTextRanges(p unsafe.Pointer, size int) {
	defer heapranges.Recover("text: clear of the taint ranges")
	heapranges.Clear(p, uintptr(size))
}

// markUnknown gives the size bytes at p, in the buffer that starts at array, the unknown origin: they are
// tainted, they belong to no request, and a report never shows them.
//
//go:noinline
func markUnknown(array, p unsafe.Pointer, size int, kind heapranges.Kind) {
	defer heapranges.Recover("text: taint ranges of an output with no known origin")
	if !mappable(size, 0) {
		return
	}
	if kind == heapranges.Private {
		keepPrivate(array)
	}
	unknown := [1]heapranges.Segment{{DstLen: uint32(size), Flags: heapranges.SegmentUnknown | heapranges.SegmentSensitive}} //nolint:gosec // mappable checked the size.
	heapranges.Map(p, uintptr(size), nil, unknown[:], kind, heapranges.GoroutineOwner())
}

// casedOutput sets the ranges of the size bytes at out, which are the upper case form (or the lower case form)
// of s. It replaces the ranges that the output has.
func casedOutput(out unsafe.Pointer, size int, s string, upper bool, kind heapranges.Kind) {
	if size == 0 {
		return
	}
	if len(s) == 0 || !heapranges.MayHaveTaint(stringData(s), uintptr(len(s))) {
		if heapranges.MayHaveTaint(out, uintptr(size)) {
			clearTextRanges(out, size)
		}
		return
	}
	mapCasedOutput(out, size, s, upper, kind)
}

//go:noinline
func mapCasedOutput(out unsafe.Pointer, size int, s string, upper bool, kind heapranges.Kind) {
	defer heapranges.Recover("text: taint ranges of a case change")
	if !mappable(size, len(s)) {
		return
	}
	var storage [heapranges.MaxRanges]heapranges.Range
	ranges := heapranges.Ranges(stringData(s), uintptr(len(s)), storage[:0])
	var m mapping
	m.dst, m.size = out, uint32(size) //nolint:gosec // mappable checked the size.
	m.src = heapranges.Input{P: stringData(s), N: uintptr(len(s))}
	m.kind, m.owner = kind, heapranges.GoroutineOwner()
	if kind == heapranges.Private {
		keepPrivate(out)
	}
	m.finish(mapCase(&m, s, upper, ranges))
}
