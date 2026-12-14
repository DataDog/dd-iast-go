// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// bytesReady mirrors the flag that the bytes hooks read in the runtime.
var bytesReady atomic.Bool

// The declarations that the tools add to bytes set this.
var bytesWoven bool

// bufferFields holds the offsets of the fields of a bytes.Buffer. It is written before the bytes hooks are
// turned on, and not after.
var bufferFields struct{ buf, off uintptr }

func setBytesReady(ready bool) {
	bytesReady.Store(ready)
	heapranges.SetBytesReady(ready)
}

// buffer reads the state of one bytes.Buffer through the offsets of the layout check.
type buffer struct{ p unsafe.Pointer }

func (b buffer) bytes() []byte { return *(*[]byte)(unsafe.Add(b.p, bufferFields.buf)) }
func (b buffer) offset() int   { return *(*int)(unsafe.Add(b.p, bufferFields.off)) }

// EnterBuffer is EnterText for the hooks of the bytes.Buffer b. It also returns the array of its storage, the
// offset of its unread content and the length of its storage before the call.
func EnterBuffer(token uint8, b unsafe.Pointer) (unsafe.Pointer, int, int, bool) {
	if b == nil || !EnterText(token) {
		return nil, 0, 0, false
	}
	// The array is on the heap, or it is memory of the application: it must not look like a part of b to the
	// compiler, because the hook declares that b does not escape.
	state := buffer{p: noescape(b)}
	buf := state.bytes()
	return bytesData(buf), state.offset(), len(buf), true
}

// BufferWrote runs after the bytes.Buffer b got the n bytes at src, of the size bytes that the caller gave.
// The storage of a buffer is memory that the application can write.
func BufferWrote(b unsafe.Pointer, n int, src unsafe.Pointer, size int) {
	executed()
	buf := buffer{p: b}.bytes()
	if n != size || n > len(buf) {
		return
	}
	appended(buf, len(buf)-n, src, size, heapranges.Exposed)
}

// BufferGrew runs after the bytes.Buffer b made room. Before the call, its storage had size bytes in the array
// at old, and its content started at off. The buffer moves its content to the start of the same array, or to a
// new array, with a copy that has no runtime hook.
func BufferGrew(b, old unsafe.Pointer, off, size int) {
	state := buffer{p: b}
	content := size - off
	if old == nil || off < 0 || content <= 0 {
		return
	}
	array := bytesData(state.bytes())
	switch {
	case array != old:
		if from := unsafe.Add(old, off); heapranges.MayHaveTaint(from, uintptr(content)) {
			copyTextRanges(array, array, from, content, heapranges.Exposed, true)
		}
	case off != 0 && state.offset() == 0:
		if heapranges.MayHaveTaint(old, uintptr(size)) {
			slideRanges(old, off, content)
		}
	}
}

// slideRanges moves the ranges of the content bytes at off to the start of the array, and removes the ranges of
// the bytes after them, which the buffer no longer holds.
//
//go:noinline
func slideRanges(array unsafe.Pointer, off, content int) {
	defer heapranges.Recover("bytes: move of the taint ranges")
	heapranges.Copy(array, unsafe.Add(array, off), uintptr(content), heapranges.Exposed, heapranges.GoroutineOwner())
	heapranges.Clear(unsafe.Add(array, content), uintptr(off))
}

// dropped removes the ranges of bytes that a bytes.Buffer no longer holds. The buffer can write them again one
// by one, with no copy that could replace the ranges.
func dropped(bytes []byte) {
	if len(bytes) == 0 {
		return
	}
	if p := bytesData(bytes); heapranges.MayHaveTaint(p, uintptr(len(bytes))) {
		clearTextRanges(p, len(bytes))
	}
}

// BufferReset runs before the bytes.Buffer b drops all its bytes.
func BufferReset(b unsafe.Pointer) {
	executed()
	if b != nil {
		dropped(buffer{p: b}.bytes())
	}
}

// BufferTruncated runs before the bytes.Buffer b drops all but the first n bytes of its content.
func BufferTruncated(b unsafe.Pointer, n int) {
	if b == nil || n <= 0 {
		// The buffer drops all its bytes through its Reset method, which has the count of this call.
		return
	}
	executed()
	state := buffer{p: b}
	buf, off := state.bytes(), state.offset()
	if off < 0 || off > len(buf) || n >= len(buf)-off {
		return
	}
	dropped(buf[off+n:])
}

// BufferReadFrom runs before the bytes.Buffer b reads from a reader. The reader writes into the free room of
// the storage: a byte that it writes must not keep a range that this memory had.
func BufferReadFrom(b unsafe.Pointer) {
	executed()
	if b != nil {
		buf := buffer{p: b}.bytes()
		dropped(buf[len(buf):cap(buf)])
	}
}

// BytesJoined runs after bytes.Join made result from the elements s and the separator sep.
func BytesJoined(result []byte, s [][]byte, sep []byte) {
	executed()
	if len(result) == 0 {
		return
	}
	tainted := len(sep) != 0 && len(s) > 1 && heapranges.MayHaveTaint(bytesData(sep), uintptr(len(sep)))
	size := 0
	for i, element := range s {
		if i != 0 {
			size += len(sep)
		}
		size += len(element)
		tainted = tainted || (len(element) != 0 && heapranges.MayHaveTaint(bytesData(element), uintptr(len(element))))
	}
	if tainted && size == len(result) {
		joinRanges(result, s, sep)
	}
}

//go:noinline
func joinRanges(result []byte, s [][]byte, sep []byte) {
	defer heapranges.Recover("bytes: taint ranges of a joined output")
	owner := heapranges.GoroutineOwner()
	at := 0
	piece := func(part []byte) {
		if len(part) != 0 && len(part) <= len(result)-at && heapranges.MayHaveTaint(bytesData(part), uintptr(len(part))) {
			heapranges.Copy(unsafe.Add(bytesData(result), at), bytesData(part), uintptr(len(part)), heapranges.Exposed, owner)
		}
		at += len(part)
	}
	for i, element := range s {
		if i != 0 {
			piece(sep)
		}
		piece(element)
	}
}

// BytesRepeated runs after bytes.Repeat made result from copies of b.
func BytesRepeated(result, b []byte) {
	executed()
	if len(b) == 0 || len(result) < len(b) || len(result)%len(b) != 0 || !heapranges.MayHaveTaint(bytesData(b), uintptr(len(b))) {
		return
	}
	repeatRanges(result, b)
}

//go:noinline
func repeatRanges(result, b []byte) {
	defer heapranges.Recover("bytes: taint ranges of a repeated output")
	owner := heapranges.GoroutineOwner()
	out := bytesData(result)
	heapranges.Copy(out, bytesData(b), uintptr(len(b)), heapranges.Exposed, owner)
	// Each copy doubles the part that has its ranges, so the number of copies stays small.
	for at := len(b); at < len(result); {
		chunk := min(at, len(result)-at)
		heapranges.Copy(unsafe.Add(out, at), out, uintptr(chunk), heapranges.Exposed, owner)
		at += chunk
	}
}

// BytesReplaced runs after bytes.Replace made result from s, with at most n copies of replacement in the place
// of old. Each part of the result gets the ranges of the part of s, or of the replacement, that it copies.
func BytesReplaced(result, s, old, replacement []byte, n int) {
	executed()
	if len(result) == 0 {
		return
	}
	if (len(s) != 0 && heapranges.MayHaveTaint(bytesData(s), uintptr(len(s)))) ||
		(len(replacement) != 0 && heapranges.MayHaveTaint(bytesData(replacement), uintptr(len(replacement)))) {
		mapReplacedOutput(result, s, old, replacement, n)
	}
}

//go:noinline
func mapReplacedOutput(result, s, old, replacement []byte, n int) {
	defer heapranges.Recover("bytes: taint ranges of a replaced output")
	if !mappable(len(result), len(s)) || !mappable(len(result), len(replacement)) {
		return
	}
	var m mapping
	m.dst, m.size = bytesData(result), uint32(len(result)) //nolint:gosec // mappable checked the size.
	m.src = heapranges.Input{P: bytesData(s), N: uintptr(len(s))}
	if len(replacement) != 0 {
		m.other = heapranges.Input{P: bytesData(replacement), N: uintptr(len(replacement))}
	}
	m.kind, m.owner = heapranges.Exposed, heapranges.GoroutineOwner()
	m.finish(mapReplace(&m, s, old, len(replacement), n))
}

// BytesCased runs after bytes.ToUpper (or bytes.ToLower) made result from s. Each output rune gets the range of
// its input rune.
func BytesCased(result, s []byte, upper bool) {
	executed()
	casedOutput(bytesData(result), len(result), bytesString(s), upper, heapranges.Exposed)
}

// bytesString returns a string that shares the memory of b. The caller keeps b live, and does not keep the
// string after b can change.
func bytesString(b []byte) string {
	return unsafe.String(unsafe.SliceData(b), len(b)) //nolint:gosec // See the function comment.
}

// BytesMapped runs after bytes.Map made result. Each byte comes from the mapping function, so the result gets
// the unknown origin, also for a clean input: the function is application code, and it can return runes of any
// value.
func BytesMapped(result []byte) {
	executed()
	if len(result) != 0 {
		out := bytesData(result)
		markUnknown(out, out, len(result), heapranges.Exposed)
	}
}

func init() {
	knobs.BytesReady = bytesReady.Load
	knobs.RestartBytes = func(failure string) {
		setBytesReady(false)
		restart(failure)
		startBytes()
	}
}
