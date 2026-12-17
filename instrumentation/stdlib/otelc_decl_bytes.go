// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package bytes

import "unsafe"

//go:linkname __dd_iast_bytes_ready runtime.ddiastBytesIsReady
func __dd_iast_bytes_ready() bool

//go:linkname __dd_iast_bytes_woven github.com/DataDog/dd-iast-go/internal/taint/propagation.bytesWoven
var __dd_iast_bytes_woven bool

func init() { __dd_iast_bytes_woven = true }

//go:linkname __dd_iast_bytes_enter github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterText
func __dd_iast_bytes_enter(uint8) bool

//go:linkname __dd_iast_bytes_enter_buffer github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterBuffer
//go:noescape
func __dd_iast_bytes_enter_buffer(uint8, unsafe.Pointer) (unsafe.Pointer, int, int, bool)

//go:linkname __dd_iast_bytes_buffer_wrote github.com/DataDog/dd-iast-go/internal/taint/propagation.BufferWrote
//go:noescape
func __dd_iast_bytes_buffer_wrote(unsafe.Pointer, int, unsafe.Pointer, int)

//go:linkname __dd_iast_bytes_buffer_grew github.com/DataDog/dd-iast-go/internal/taint/propagation.BufferGrew
//go:noescape
func __dd_iast_bytes_buffer_grew(unsafe.Pointer, unsafe.Pointer, int, int)

//go:linkname __dd_iast_bytes_buffer_reset github.com/DataDog/dd-iast-go/internal/taint/propagation.BufferReset
//go:noescape
func __dd_iast_bytes_buffer_reset(unsafe.Pointer)

//go:linkname __dd_iast_bytes_buffer_truncated github.com/DataDog/dd-iast-go/internal/taint/propagation.BufferTruncated
//go:noescape
func __dd_iast_bytes_buffer_truncated(unsafe.Pointer, int)

//go:linkname __dd_iast_bytes_buffer_read_from github.com/DataDog/dd-iast-go/internal/taint/propagation.BufferReadFrom
//go:noescape
func __dd_iast_bytes_buffer_read_from(unsafe.Pointer)

//go:linkname __dd_iast_bytes_joined github.com/DataDog/dd-iast-go/internal/taint/propagation.BytesJoined
//go:noescape
func __dd_iast_bytes_joined([]byte, [][]byte, []byte)

//go:linkname __dd_iast_bytes_repeated github.com/DataDog/dd-iast-go/internal/taint/propagation.BytesRepeated
//go:noescape
func __dd_iast_bytes_repeated([]byte, []byte)

//go:linkname __dd_iast_bytes_replaced github.com/DataDog/dd-iast-go/internal/taint/propagation.BytesReplaced
//go:noescape
func __dd_iast_bytes_replaced([]byte, []byte, []byte, []byte, int)

//go:linkname __dd_iast_bytes_cased github.com/DataDog/dd-iast-go/internal/taint/propagation.BytesCased
//go:noescape
func __dd_iast_bytes_cased([]byte, []byte, bool)

//go:linkname __dd_iast_bytes_mapped github.com/DataDog/dd-iast-go/internal/taint/propagation.BytesMapped
//go:noescape
func __dd_iast_bytes_mapped([]byte)

//go:noinline
func __dd_iast_bytes_write(token uint8, b *Buffer, p []byte) (int, error, bool) {
	if !__dd_iast_bytes_enter(token) {
		return 0, nil, false
	}
	n, err := b.Write(p)
	__dd_iast_bytes_buffer_wrote(unsafe.Pointer(b), n, unsafe.Pointer(unsafe.SliceData(p)), len(p))
	return n, err, true
}

//go:noinline
func __dd_iast_bytes_write_string(token uint8, b *Buffer, s string) (int, error, bool) {
	if !__dd_iast_bytes_enter(token) {
		return 0, nil, false
	}
	n, err := b.WriteString(s)
	__dd_iast_bytes_buffer_wrote(unsafe.Pointer(b), n, unsafe.Pointer(unsafe.StringData(s)), len(s))
	return n, err, true
}

//go:noinline
func __dd_iast_bytes_grow(token uint8, b *Buffer, n int) (int, bool) {
	data, off, size, ok := __dd_iast_bytes_enter_buffer(token, unsafe.Pointer(b))
	if !ok {
		return 0, false
	}
	m := b.grow(n)
	__dd_iast_bytes_buffer_grew(unsafe.Pointer(b), data, off, size)
	return m, true
}

func __dd_iast_bytes_reset(b *Buffer) { __dd_iast_bytes_buffer_reset(unsafe.Pointer(b)) }

func __dd_iast_bytes_truncate(b *Buffer, n int) {
	__dd_iast_bytes_buffer_truncated(unsafe.Pointer(b), n)
}

func __dd_iast_bytes_read_from(b *Buffer) { __dd_iast_bytes_buffer_read_from(unsafe.Pointer(b)) }

//go:noinline
func __dd_iast_bytes_join(token uint8, s [][]byte, sep []byte) ([]byte, bool) {
	if !__dd_iast_bytes_enter(token) {
		return nil, false
	}
	result := Join(s, sep)
	__dd_iast_bytes_joined(result, s, sep)
	return result, true
}

//go:noinline
func __dd_iast_bytes_repeat(token uint8, b []byte, count int) ([]byte, bool) {
	if !__dd_iast_bytes_enter(token) {
		return nil, false
	}
	result := Repeat(b, count)
	__dd_iast_bytes_repeated(result, b)
	return result, true
}

//go:noinline
func __dd_iast_bytes_replace(token uint8, s, old, replacement []byte, n int) ([]byte, bool) {
	if !__dd_iast_bytes_enter(token) {
		return nil, false
	}
	result := Replace(s, old, replacement, n)
	__dd_iast_bytes_replaced(result, s, old, replacement, n)
	return result, true
}

//go:noinline
func __dd_iast_bytes_to_upper(token uint8, s []byte) ([]byte, bool) {
	if !__dd_iast_bytes_enter(token) {
		return nil, false
	}
	result := ToUpper(s)
	__dd_iast_bytes_cased(result, s, true)
	return result, true
}

//go:noinline
func __dd_iast_bytes_to_lower(token uint8, s []byte) ([]byte, bool) {
	if !__dd_iast_bytes_enter(token) {
		return nil, false
	}
	result := ToLower(s)
	__dd_iast_bytes_cased(result, s, false)
	return result, true
}

//go:noinline
func __dd_iast_bytes_map(token uint8, mapping func(r rune) rune, s []byte) ([]byte, bool) {
	if !__dd_iast_bytes_enter(token) {
		return nil, false
	}
	result := Map(mapping, s)
	__dd_iast_bytes_mapped(result)
	return result, true
}
