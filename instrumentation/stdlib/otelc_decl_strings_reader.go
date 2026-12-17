// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package strings

import "unsafe"

//go:linkname __dd_iast_reader_ready runtime.ddiastReaderIsReady
func __dd_iast_reader_ready() bool

//go:linkname __dd_iast_reader_woven github.com/DataDog/dd-iast-go/internal/taint/propagation.stringsReaderWoven
var __dd_iast_reader_woven bool

func init() { __dd_iast_reader_woven = true }

//go:linkname __dd_iast_reader_enter github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterStringsReader
//go:noescape
func __dd_iast_reader_enter(uint8, unsafe.Pointer, unsafe.Pointer, int) bool

//go:linkname __dd_iast_reader_offset github.com/DataDog/dd-iast-go/internal/taint/propagation.StringsReaderOffset
//go:noescape
func __dd_iast_reader_offset(unsafe.Pointer) int64

//go:linkname __dd_iast_reader_copied github.com/DataDog/dd-iast-go/internal/taint/propagation.StringsReaderCopied
//go:noescape
func __dd_iast_reader_copied(unsafe.Pointer, int64, unsafe.Pointer, int)

//go:noinline
func __dd_iast_reader_read(token uint8, r *Reader, b []byte) (int, error, bool) {
	data := unsafe.Pointer(unsafe.SliceData(b))
	if !__dd_iast_reader_enter(token, unsafe.Pointer(r), data, len(b)) {
		return 0, nil, false
	}
	off := __dd_iast_reader_offset(unsafe.Pointer(r))
	n, err := r.Read(b)
	__dd_iast_reader_copied(unsafe.Pointer(r), off, data, n)
	return n, err, true
}

//go:noinline
func __dd_iast_reader_read_at(token uint8, r *Reader, b []byte, off int64) (int, error, bool) {
	data := unsafe.Pointer(unsafe.SliceData(b))
	if !__dd_iast_reader_enter(token, unsafe.Pointer(r), data, len(b)) {
		return 0, nil, false
	}
	n, err := r.ReadAt(b, off)
	__dd_iast_reader_copied(unsafe.Pointer(r), off, data, n)
	return n, err, true
}
