// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package bufio

import "unsafe"

//go:linkname __dd_iast_reader_ready runtime.ddiastReaderIsReady
func __dd_iast_reader_ready() bool

//go:linkname __dd_iast_bufio_woven github.com/DataDog/dd-iast-go/internal/taint/propagation.bufioWoven
var __dd_iast_bufio_woven bool

func init() { __dd_iast_bufio_woven = true }

//go:linkname __dd_iast_bufio_enter_fill github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterBufioFill
//go:noescape
func __dd_iast_bufio_enter_fill(uint8, unsafe.Pointer) bool

//go:linkname __dd_iast_bufio_fill_before github.com/DataDog/dd-iast-go/internal/taint/propagation.BufioFillBefore
//go:noescape
func __dd_iast_bufio_fill_before(unsafe.Pointer, unsafe.Pointer, uintptr) int

//go:linkname __dd_iast_bufio_fill_after github.com/DataDog/dd-iast-go/internal/taint/propagation.BufioFillAfter
//go:noescape
func __dd_iast_bufio_fill_after(unsafe.Pointer, unsafe.Pointer, int)

//go:linkname __dd_iast_bufio_enter_read github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterBufioRead
//go:noescape
func __dd_iast_bufio_enter_read(uint8, unsafe.Pointer, unsafe.Pointer, int) (int, uint8)

//go:linkname __dd_iast_bufio_read_after github.com/DataDog/dd-iast-go/internal/taint/propagation.BufioReadAfter
//go:noescape
func __dd_iast_bufio_read_after(unsafe.Pointer, unsafe.Pointer, int, int, uint8)

//go:linkname __dd_iast_bufio_direct_before github.com/DataDog/dd-iast-go/internal/taint/propagation.BufioDirectBefore
//go:noescape
func __dd_iast_bufio_direct_before(unsafe.Pointer, int, unsafe.Pointer, uintptr)

//go:linkname __dd_iast_bufio_direct_after github.com/DataDog/dd-iast-go/internal/taint/propagation.BufioDirectAfter
//go:noescape
func __dd_iast_bufio_direct_after(unsafe.Pointer, int, int, unsafe.Pointer, uintptr)

//go:linkname __dd_iast_bufio_enter_read_bytes github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterBufioReadBytes
func __dd_iast_bufio_enter_read_bytes(uint8) bool

//go:linkname __dd_iast_bufio_read_bytes_after github.com/DataDog/dd-iast-go/internal/taint/propagation.BufioReadBytesAfter
//go:noescape
func __dd_iast_bufio_read_bytes_after(unsafe.Pointer, unsafe.Pointer, int)

//go:noinline
func __dd_iast_bufio_fill(token uint8, b *Reader) bool {
	if !__dd_iast_bufio_enter_fill(token, unsafe.Pointer(b)) {
		return false
	}
	__dd_iast_bufio_fill_tainted(b)
	return true
}

// The saved ranges are on the stack of this function: a fill of a buffer that has no range does not pay for it.
//
//go:noinline
func __dd_iast_bufio_fill_tainted(b *Reader) {
	var log [202]uint64
	unread := __dd_iast_bufio_fill_before(unsafe.Pointer(b), unsafe.Pointer(&log), unsafe.Sizeof(log))
	b.fill()
	__dd_iast_bufio_fill_after(unsafe.Pointer(b), unsafe.Pointer(&log), unread)
}

//go:noinline
func __dd_iast_bufio_read(token uint8, b *Reader, p []byte) (int, error, bool) {
	data := unsafe.Pointer(unsafe.SliceData(p))
	r, path := __dd_iast_bufio_enter_read(token, unsafe.Pointer(b), data, len(p))
	switch path {
	case 0:
		return 0, nil, false
	case 3:
		n, err := __dd_iast_bufio_read_direct(b, p)
		return n, err, true
	}
	n, err := b.Read(p)
	__dd_iast_bufio_read_after(unsafe.Pointer(b), data, n, r, path)
	return n, err, true
}

// The saved ranges are on the stack of this function: only a direct read into a destination that has a range
// pays for it.
//
//go:noinline
func __dd_iast_bufio_read_direct(b *Reader, p []byte) (int, error) {
	var logs [404]uint64
	data := unsafe.Pointer(unsafe.SliceData(p))
	__dd_iast_bufio_direct_before(data, len(p), unsafe.Pointer(&logs), unsafe.Sizeof(logs))
	n, err := b.Read(p)
	__dd_iast_bufio_direct_after(data, len(p), n, unsafe.Pointer(&logs), unsafe.Sizeof(logs))
	return n, err
}

//go:noinline
func __dd_iast_bufio_read_bytes(token uint8, b *Reader, delim byte) ([]byte, error, bool) {
	if !__dd_iast_bufio_enter_read_bytes(token) {
		return nil, nil, false
	}
	line, err := b.ReadBytes(delim)
	__dd_iast_bufio_read_bytes_after(unsafe.Pointer(b), unsafe.Pointer(unsafe.SliceData(line)), len(line))
	return line, err, true
}
