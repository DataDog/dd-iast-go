// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"math"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// fmtReady mirrors the flag that the fmt hooks read in the runtime.
var fmtReady atomic.Bool

// The declarations that the tools add to fmt set this.
var fmtWoven bool

// fmtFields is written before the fmt hooks are turned on, and not after.
var fmtFields fmtLayout

// analysisFailure makes the range work of a fmt hook panic when it counts down to 0, for tests.
var analysisFailure atomic.Int64

func setFmtReady(ready bool) {
	fmtReady.Store(ready)
	heapranges.SetFmtReady(ready)
}

func failAnalysis() {
	if analysisFailure.Load() != 0 && analysisFailure.Add(-1) == 0 {
		panic("forced failure of the fmt range work")
	}
}

// bytesData returns the address of the first byte of b. The caller keeps b live while it uses the address.
func bytesData(b []byte) unsafe.Pointer {
	return unsafe.Pointer(unsafe.SliceData(b)) //nolint:gosec // See the function comment.
}

// stringData returns the address of the first byte of s. The caller keeps s live while it uses the address.
func stringData(s string) unsafe.Pointer {
	return unsafe.Pointer(unsafe.StringData(s)) //nolint:gosec // See the function comment.
}

// EnterFmt reports whether a fmt hook wraps the current call. It returns false in the call that the wrapper
// itself makes to the original function. When it returns true, the next call of the hooked function on this
// goroutine runs the original function.
func EnterFmt(token uint8) bool {
	if heapranges.TakeGoroutineToken(token) || !heapranges.Enabled() {
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

// EnterFmtFormatter is EnterFmt for the hooks of the fmt formatter f. It also returns the array and the length
// of the output buffer before the call.
func EnterFmtFormatter(token uint8, f unsafe.Pointer) (unsafe.Pointer, int, bool) {
	if !EnterFmt(token) {
		return nil, 0, false
	}
	// The result is the array of the fmt buffer, which is always on the heap: it must not look like a part of f
	// to the compiler, because the hook declares that f does not escape.
	buf := formatter{p: noescape(f), layout: &fmtFields}.buffer()
	return bytesData(buf), len(buf), true
}

//go:linkname noescape runtime.noescape
//go:noescape
func noescape(unsafe.Pointer) unsafe.Pointer

// privateMark is the label that keepPrivate sets for a moment. It names no request.
const privateMark heapranges.Origin = 1 << 54

// keepPrivate records that only fmt writes the array at p, when the array has no range yet. Without this
// record, the first range makes the array memory that the application can write, and each range then needs a
// copy of its bytes in the snapshot area of the request. The record needs a label: the label is removed at once.
func keepPrivate(p unsafe.Pointer) {
	if heapranges.MayHaveTaint(p, 1) {
		return
	}
	heapranges.Set(p, 1, privateMark, heapranges.Private)
	heapranges.Clear(p, 1)
}

// copyRanges gives the size bytes at dst, in the fmt buffer that starts at array, the ranges of the bytes at src.
//
//go:noinline
func copyRanges(array, dst, src unsafe.Pointer, size int, tainted bool) {
	defer heapranges.Recover("fmt: copy of the taint ranges")
	failAnalysis()
	if tainted {
		keepPrivate(array)
	}
	heapranges.Copy(dst, src, uintptr(size), heapranges.Private, heapranges.GoroutineOwner())
}

//go:noinline
func clearRanges(p unsafe.Pointer, size int) {
	defer heapranges.Recover("fmt: clear of the taint ranges")
	failAnalysis()
	heapranges.Clear(p, uintptr(size))
}

// FmtWrote runs after the fmt buffer b, which had n bytes, got the size bytes at src.
func FmtWrote(b unsafe.Pointer, n int, src unsafe.Pointer, size int) {
	buf := *(*[]byte)(b)
	if size <= 0 || n < 0 || len(buf)-n != size {
		return
	}
	array := bytesData(buf)
	dst := unsafe.Add(array, n)
	tainted := heapranges.MayHaveTaint(src, uintptr(size))
	if tainted || heapranges.MayHaveTaint(dst, uintptr(size)) {
		copyRanges(array, dst, src, size, tainted)
	}
}

// FmtPadded runs after the formatter f added padding to its buffer, which had n bytes in the array at old.
// The padding is clean, and a buffer that fmt moved keeps the ranges of its content.
func FmtPadded(f, old unsafe.Pointer, n int) {
	buf := formatter{p: f, layout: &fmtFields}.buffer()
	if n < 0 || len(buf) <= n {
		return
	}
	array := bytesData(buf)
	if array != old {
		// The new array has no range yet.
		if n != 0 && heapranges.MayHaveTaint(old, uintptr(n)) {
			copyRanges(array, array, old, n, true)
		}
		return
	}
	if heapranges.MayHaveTaint(array, uintptr(len(buf))) {
		clearRanges(unsafe.Add(array, n), len(buf)-n)
	}
}

// FmtHex runs after the formatter f added the hexadecimal form of s (or of b, when b is not nil) to its buffer,
// which had n bytes. Each pair of digits gets the range of its input byte.
func FmtHex(f unsafe.Pointer, n int, s string, b []byte) {
	state := formatter{p: f, layout: &fmtFields}
	buf := state.buffer()
	if n < 0 || len(buf) <= n {
		return
	}
	src, size := stringData(s), len(s)
	if b != nil {
		src, size = bytesData(b), len(b)
	}
	out := buf[n:]
	dst := bytesData(out)
	if size == 0 || !heapranges.MayHaveTaint(src, uintptr(size)) {
		if heapranges.MayHaveTaint(dst, uintptr(len(out))) {
			clearRanges(dst, len(out))
		}
		return
	}
	mapHexOutput(state, bytesData(buf), out, src, size)
}

//go:noinline
func mapHexOutput(state formatter, array unsafe.Pointer, out []byte, src unsafe.Pointer, size int) {
	defer heapranges.Recover("fmt: taint ranges of a hexadecimal output")
	failAnalysis()
	shape := hexShape{count: size, prefix: state.flag(state.layout.sharp), separated: state.flag(state.layout.space)}
	if state.flag(state.layout.precPresent) {
		shape.count = max(0, min(shape.count, state.int(state.layout.prec)))
	}
	width := shape.width()
	if width == 0 {
		return
	}
	left, right := 0, 0
	if wid := state.int(state.layout.wid); state.flag(state.layout.widPresent) && wid > width {
		if state.flag(state.layout.minus) {
			right = wid - width
		} else {
			left = wid - width
		}
	}
	if !mappable(len(out), size) {
		return
	}
	var m mapping
	m.dst, m.size = bytesData(out), uint32(len(out)) //nolint:gosec // mappable checked the size.
	m.src = heapranges.Input{P: src, N: uintptr(size)}
	m.kind, m.owner = heapranges.Private, heapranges.GoroutineOwner()
	keepPrivate(array)
	complete := len(out) == left+width+right
	if complete {
		m.constant(left)
		complete = mapHex(&m, shape)
		if complete {
			m.constant(right)
		}
	} else {
		m.failed = true
	}
	m.finish(complete)
}

// FmtQuoted runs after the formatter f added the quoted form of s to its buffer, which had n bytes. The bytes
// of each quoted rune get the range of that rune. A back-quoted output is a copy of s, which already has its
// ranges.
func FmtQuoted(f unsafe.Pointer, n int, s string) {
	state := formatter{p: f, layout: &fmtFields}
	clearScratch(f)
	buf := state.buffer()
	if n < 0 || len(buf) <= n || len(s) == 0 || !heapranges.MayHaveTaint(stringData(s), uintptr(len(s))) {
		return
	}
	mapQuotedOutput(state, bytesData(buf), buf[n:], s)
}

// clearScratch removes the ranges of the scratch array of the formatter f. strconv.AppendQuote, which fmt calls
// with this array, gives it the ranges of a quoted value; fmt later writes the digits of a number there.
func clearScratch(f unsafe.Pointer) {
	if scratch := unsafe.Add(f, fmtFields.intbuf); heapranges.MayHaveTaint(scratch, fmtFields.intbufSize) {
		clearRanges(scratch, int(fmtFields.intbufSize))
	}
}

//go:noinline
func mapQuotedOutput(state formatter, array unsafe.Pointer, out []byte, s string) {
	defer heapranges.Recover("fmt: taint ranges of a quoted output")
	failAnalysis()
	minus := state.flag(state.layout.minus)
	// The text is after the padding, or before it with the minus flag. A quote is never a padding byte.
	text := 0
	if state.flag(state.layout.widPresent) && !minus {
		padding := byte(' ')
		if state.flag(state.layout.zero) {
			padding = '0'
		}
		for text < len(out) && out[text] == padding {
			text++
		}
	}
	if text == len(out) || out[text] != '"' {
		return
	}
	limit := math.MaxInt
	if state.flag(state.layout.precPresent) {
		limit = state.int(state.layout.prec)
	}
	if !mappable(len(out), len(s)) {
		return
	}
	var m mapping
	m.dst, m.size = bytesData(out), uint32(len(out)) //nolint:gosec // mappable checked the size.
	m.src = heapranges.Input{P: stringData(s), N: uintptr(len(s))}
	m.kind, m.owner = heapranges.Private, heapranges.GoroutineOwner()
	keepPrivate(array)
	m.constant(text)
	scan := mapQuoted(&m, s, limit, state.flag(state.layout.plus), false)
	if scan.complete {
		padding := 0
		if state.flag(state.layout.widPresent) {
			padding = max(0, state.int(state.layout.wid)-scan.runes)
		}
		end := text + scan.bytes
		switch {
		case end > len(out) || out[end-1] != '"':
			m.failed = true
		case minus && len(out)-end == padding:
			m.constant(padding)
		case minus || text != padding || end != len(out):
			m.failed = true
		}
	}
	m.finish(scan.complete)
}

// FmtFreed runs before the printer p goes back to the pool of fmt: the next user of its buffer must find no
// range in it.
func FmtFreed(p unsafe.Pointer) {
	// Each call of a fmt function frees its printer 1 time: this is the count of the propagations of the requests
	// that are analyzed.
	if heapranges.GoroutineOwner() != heapranges.NoOwner && heapranges.Enabled() {
		telemetry.ExecutedPropagation.Add(1)
	}
	clearScratch(unsafe.Add(p, fmtFields.printerFmt))
	buf := *(*[]byte)(unsafe.Add(p, fmtFields.printerBuf))
	if len(buf) == 0 {
		return
	}
	if array := bytesData(buf); heapranges.MayHaveTaint(array, uintptr(len(buf))) {
		clearRanges(array, len(buf))
	}
}

func init() {
	knobs.FmtHookPoints = fmtHookPoints
	knobs.FmtReady = fmtReady.Load
	knobs.RestartFmt = func(failure string) {
		setFmtReady(false)
		layoutFailure = failure == "layout"
		goVersion = runtimeVersion
		if failure == "minor" {
			goVersion = func() string { return "go1.25.0" }
		}
		probeFailure = ""
		if failure != "layout" && failure != "minor" {
			probeFailure = failure
		}
		startFmt()
	}
	knobs.ProbeFmt = func() string {
		if !fmtWoven || !heapranges.Enabled() {
			return ""
		}
		setFmtReady(true)
		hook := probeFmt()
		setFmtReady(hook == "")
		return hook
	}
	knobs.ScannedBytes = scannedBytes.Load
	knobs.FailFmtAnalysis = analysisFailure.Store
	knobs.PendingFmtFailure = analysisFailure.Load
}
