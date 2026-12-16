// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// The paths of (*bufio.Reader).Read. The hook finds the path from the state of the reader before the call.
const (
	readNotWrapped uint8 = iota
	// readBuffered copies bytes that the buffer already has.
	readBuffered
	// readRefill reads from the inner reader into the empty buffer, then copies.
	readRefill
	// readDirect gives the destination to the inner reader: the buffer is empty and not larger.
	readDirect
)

// bufioState is the buffer of a bufio.Reader, with its read and write positions.
type bufioState struct {
	buf        unsafe.Pointer
	size, r, w int
}

func bufioStateOf(b unsafe.Pointer) bufioState {
	buf := *(*[]byte)(unsafe.Add(b, bufioFields.buf))
	return bufioState{buf: bytesData(buf), size: len(buf), r: *(*int)(unsafe.Add(b, bufioFields.r)), w: *(*int)(unsafe.Add(b, bufioFields.w))}
}

func (s bufioState) valid() bool { return 0 <= s.r && s.r <= s.w && s.w <= s.size }

func (s bufioState) tainted() bool {
	return s.size != 0 && heapranges.MayHaveTaint(s.buf, uintptr(s.size))
}

// EnterBufioFill reports whether the hook of (*bufio.Reader).fill wraps the current call. It returns false in
// the call that the wrapper itself makes to the original function, and when the buffer has no range: the
// bytes that the inner reader writes then have exactly the ranges that a hooked source sets during the call.
// A nil reader is not wrapped: the original function gives its own panic.
func EnterBufioFill(token uint8, b unsafe.Pointer) bool {
	if heapranges.TakeGoroutineToken(token) || !bufioOn.Load() {
		return false
	}
	countReaderCall()
	if b == nil {
		return false
	}
	if s := bufioStateOf(b); !s.valid() || !s.tainted() {
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

// BufioFillBefore runs before (*bufio.Reader).fill moves the unread bytes of b to the start of its buffer and
// reads into the rest. It saves the ranges of the unread bytes in the size bytes at log, and clears the buffer:
// a byte that the inner reader writes must not keep the range of the byte that it replaces. It returns the
// number of unread bytes whose ranges BufioFillAfter must set again.
func BufioFillBefore(b, log unsafe.Pointer, size uintptr) int {
	if size < unsafe.Sizeof(heapranges.RangeLog{}) {
		log = nil
	}
	return saveUnread(bufioStateOf(b), (*heapranges.RangeLog)(log))
}

//go:noinline
func saveUnread(s bufioState, log *heapranges.RangeLog) (unread int) {
	defer heapranges.Recover("bufio: save of the taint ranges of the unread bytes")
	failReaderAnalysis()
	if !s.valid() || s.size == 0 {
		return 0
	}
	if log != nil && s.w > s.r {
		log.Record(unsafe.Add(s.buf, s.r), uintptr(s.w-s.r), 0)
		unread = s.w - s.r
	}
	heapranges.Clear(s.buf, uintptr(s.size))
	return unread
}

// BufioFillAfter runs after (*bufio.Reader).fill: the unread bytes, now at the start of the buffer, get the
// ranges that BufioFillBefore saved in log.
func BufioFillAfter(b, log unsafe.Pointer, unread int) {
	if unread > 0 {
		restoreUnread(bufioStateOf(b), (*heapranges.RangeLog)(log), unread)
	}
}

//go:noinline
func restoreUnread(s bufioState, log *heapranges.RangeLog, unread int) {
	defer heapranges.Recover("bufio: taint ranges of the unread bytes")
	failReaderAnalysis()
	if !s.valid() || s.r != 0 || s.w < unread {
		return
	}
	log.Apply(s.buf, uintptr(unread), heapranges.Exposed, heapranges.GoroutineOwner())
}

// EnterBufioRead reports which path of (*bufio.Reader).Read the hook wraps for a destination of size bytes at
// p, and the read position of b. readNotWrapped means that the original function runs with no wrapper: in the
// call that the wrapper itself makes, for a nil reader, and when no byte of the call can have a range.
func EnterBufioRead(token uint8, b, p unsafe.Pointer, size int) (int, uint8) {
	if heapranges.TakeGoroutineToken(token) || !bufioOn.Load() {
		return 0, readNotWrapped
	}
	countReaderCall()
	if b == nil || size <= 0 {
		return 0, readNotWrapped
	}
	s := bufioStateOf(b)
	if !s.valid() {
		return 0, readNotWrapped
	}
	if s.r == s.w && s.tainted() {
		// The buffer has no unread byte: the ranges that it still has are those of bytes that were read. A
		// direct read does not write the buffer, but UnreadByte then puts the last byte of that read in it.
		clearReaderRanges(s.buf, s.size)
	}
	path := readRefill
	switch {
	case s.r != s.w:
		if !s.tainted() && !heapranges.MayHaveTaint(p, uintptr(size)) {
			return 0, readNotWrapped
		}
		path = readBuffered
	case !taintCanAppear():
		return 0, readNotWrapped
	case size >= s.size:
		// The inner reader writes into p. Without a range in p, the bytes that it writes have exactly the ranges
		// that a hooked source sets during the call.
		if !heapranges.MayHaveTaint(p, uintptr(size)) {
			return 0, readNotWrapped
		}
		path = readDirect
	}
	heapranges.SetGoroutineToken(token)
	return s.r, path
}

// BufioReadAfter runs after (*bufio.Reader).Read copied n bytes from the buffer of b to p. r is the read
// position before the call.
func BufioReadAfter(b, p unsafe.Pointer, n, r int, path uint8) {
	if n <= 0 {
		return
	}
	s := bufioStateOf(b)
	src, known := s.buf, false
	switch path {
	case readBuffered:
		src, known = unsafe.Add(s.buf, r), s.valid() && r >= 0 && s.r-n == r
	case readRefill:
		known = s.valid() && s.r == n
	}
	tainted := heapranges.MayHaveTaint(p, uintptr(n))
	switch {
	case !known:
		// The call did not move the read position as the path does: the source of the bytes is not known.
		if tainted {
			clearReaderRanges(p, n)
		}
	case tainted || s.tainted():
		copyReaderRanges(p, src, n)
	}
}

// directLogs holds the ranges of the destination of a direct read: those that it had before the call, and
// those that a hooked source set during the call.
type directLogs struct{ before, during heapranges.RangeLog }

// BufioDirectBefore runs before the inner reader of a bufio.Reader writes into the size bytes at p. It saves the
// ranges of p in the logsSize bytes at logs, and clears them: a byte that the inner reader writes must not keep
// the range of the byte that it replaces.
func BufioDirectBefore(p unsafe.Pointer, size int, logs unsafe.Pointer, logsSize uintptr) {
	if logsSize < unsafe.Sizeof(directLogs{}) {
		logs = nil
	}
	saveDestination(p, size, (*directLogs)(logs))
}

//go:noinline
func saveDestination(p unsafe.Pointer, size int, logs *directLogs) {
	defer heapranges.Recover("bufio: save of the taint ranges of the destination")
	failReaderAnalysis()
	if logs != nil {
		logs.before.Record(p, uintptr(size), 0)
	}
	heapranges.Clear(p, uintptr(size))
}

// BufioDirectAfter runs after the inner reader wrote n bytes at p: the bytes after them get the ranges that
// BufioDirectBefore saved.
func BufioDirectAfter(p unsafe.Pointer, size, n int, logs unsafe.Pointer, logsSize uintptr) {
	if logsSize < unsafe.Sizeof(directLogs{}) || n < 0 || n >= size {
		return
	}
	restoreDestination(p, size, n, (*directLogs)(logs))
}

//go:noinline
func restoreDestination(p unsafe.Pointer, size, n int, logs *directLogs) {
	defer heapranges.Recover("bufio: taint ranges of the destination")
	failReaderAnalysis()
	labelled := n > 0 && heapranges.MayHaveTaint(p, uintptr(n))
	if labelled {
		logs.during.Record(p, uintptr(n), 0)
	}
	owner := heapranges.GoroutineOwner()
	// The log has no offset to start from: the saved ranges go back on all of p, then the written bytes get
	// their own ranges again.
	logs.before.Apply(p, uintptr(size), heapranges.Exposed, owner)
	switch {
	case labelled:
		logs.during.Apply(p, uintptr(n), heapranges.Exposed, owner)
	case n > 0:
		heapranges.Clear(p, uintptr(n))
	}
}

// EnterBufioReadBytes reports whether the hook of (*bufio.Reader).ReadBytes wraps the current call. It returns
// false in the call that the wrapper itself makes to the original function.
func EnterBufioReadBytes(token uint8) bool {
	if heapranges.TakeGoroutineToken(token) || !bufioOn.Load() {
		return false
	}
	countReaderCall()
	if !taintCanAppear() {
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

// BufioReadBytesAfter runs after (*bufio.Reader).ReadBytes returned the size bytes at result. The last part of
// the result is a copy of the bytes that are before the read position of b. An earlier part is a copy of a
// buffer content that is gone: it gets no range.
func BufioReadBytesAfter(b, result unsafe.Pointer, size int) {
	if b == nil || size <= 0 {
		return
	}
	s := bufioStateOf(b)
	if !s.valid() || !s.tainted() {
		return
	}
	last := min(size, s.r)
	if last > 0 {
		copyReaderRanges(unsafe.Add(result, size-last), unsafe.Add(s.buf, s.r-last), last)
	}
}
