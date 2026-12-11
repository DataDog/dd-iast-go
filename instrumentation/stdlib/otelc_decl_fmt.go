// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package fmt

import "unsafe"

//go:linkname __dd_iast_fmt_ready runtime.ddiastFmtIsReady
func __dd_iast_fmt_ready() bool

//go:linkname __dd_iast_fmt_woven github.com/DataDog/dd-iast-go/internal/taint/propagation.fmtWoven
var __dd_iast_fmt_woven bool

func init() { __dd_iast_fmt_woven = true }

//go:linkname __dd_iast_fmt_enter github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterFmt
func __dd_iast_fmt_enter(uint8) bool

//go:linkname __dd_iast_fmt_enter_formatter github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterFmtFormatter
//go:noescape
func __dd_iast_fmt_enter_formatter(uint8, unsafe.Pointer) (unsafe.Pointer, int, bool)

//go:linkname __dd_iast_fmt_wrote github.com/DataDog/dd-iast-go/internal/taint/propagation.FmtWrote
//go:noescape
func __dd_iast_fmt_wrote(unsafe.Pointer, int, unsafe.Pointer, int)

//go:linkname __dd_iast_fmt_padded github.com/DataDog/dd-iast-go/internal/taint/propagation.FmtPadded
//go:noescape
func __dd_iast_fmt_padded(unsafe.Pointer, unsafe.Pointer, int)

//go:linkname __dd_iast_fmt_hex github.com/DataDog/dd-iast-go/internal/taint/propagation.FmtHex
//go:noescape
func __dd_iast_fmt_hex(unsafe.Pointer, int, string, []byte)

//go:linkname __dd_iast_fmt_quoted github.com/DataDog/dd-iast-go/internal/taint/propagation.FmtQuoted
//go:noescape
func __dd_iast_fmt_quoted(unsafe.Pointer, int, string)

//go:linkname __dd_iast_fmt_freed github.com/DataDog/dd-iast-go/internal/taint/propagation.FmtFreed
//go:noescape
func __dd_iast_fmt_freed(unsafe.Pointer)

//go:noinline
func __dd_iast_fmt_write(token uint8, b *buffer, p []byte) bool {
	if !__dd_iast_fmt_enter(token) {
		return false
	}
	n := len(*b)
	b.write(p)
	__dd_iast_fmt_wrote(unsafe.Pointer(b), n, unsafe.Pointer(unsafe.SliceData(p)), len(p))
	return true
}

//go:noinline
func __dd_iast_fmt_write_string(token uint8, b *buffer, s string) bool {
	if !__dd_iast_fmt_enter(token) {
		return false
	}
	n := len(*b)
	b.writeString(s)
	__dd_iast_fmt_wrote(unsafe.Pointer(b), n, unsafe.Pointer(unsafe.StringData(s)), len(s))
	return true
}

//go:noinline
func __dd_iast_fmt_write_padding(token uint8, f *fmt, n int) bool {
	data, size, ok := __dd_iast_fmt_enter_formatter(token, unsafe.Pointer(f))
	if !ok {
		return false
	}
	f.writePadding(n)
	__dd_iast_fmt_padded(unsafe.Pointer(f), data, size)
	return true
}

//go:noinline
func __dd_iast_fmt_sbx(token uint8, f *fmt, s string, b []byte, digits string) bool {
	_, size, ok := __dd_iast_fmt_enter_formatter(token, unsafe.Pointer(f))
	if !ok {
		return false
	}
	f.fmtSbx(s, b, digits)
	__dd_iast_fmt_hex(unsafe.Pointer(f), size, s, b)
	return true
}

//go:noinline
func __dd_iast_fmt_q(token uint8, f *fmt, s string) bool {
	_, size, ok := __dd_iast_fmt_enter_formatter(token, unsafe.Pointer(f))
	if !ok {
		return false
	}
	f.fmtQ(s)
	__dd_iast_fmt_quoted(unsafe.Pointer(f), size, s)
	return true
}

func __dd_iast_fmt_free(p *pp) { __dd_iast_fmt_freed(unsafe.Pointer(p)) }
