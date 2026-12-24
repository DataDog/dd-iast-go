// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore && goexperiment.jsonv2

package jsontext

import "unsafe"

//go:linkname __dd_iast_json_ready runtime.ddiastJSONV2IsReady
func __dd_iast_json_ready() bool

//go:linkname __dd_iast_json_woven github.com/DataDog/dd-iast-go/internal/taint/propagation.jsonV2Woven
var __dd_iast_json_woven bool

func init() { __dd_iast_json_woven = true }

//go:linkname __dd_iast_json_enter_fetch github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterJSONV2Fetch
//go:noescape
func __dd_iast_json_enter_fetch(uint8, unsafe.Pointer) bool

//go:linkname __dd_iast_json_fetch_before github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONV2FetchBefore
//go:noescape
func __dd_iast_json_fetch_before(unsafe.Pointer, unsafe.Pointer, uintptr) (int, uint8)

//go:linkname __dd_iast_json_fetch_end github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONRefillEnd
func __dd_iast_json_fetch_end(uint8)

//go:linkname __dd_iast_json_fetch_after github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONV2FetchAfter
//go:noescape
func __dd_iast_json_fetch_after(unsafe.Pointer, unsafe.Pointer, int, uint8)

//go:linkname __dd_iast_json_read_value_begin github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONV2ReadValueBegin
//go:noescape
func __dd_iast_json_read_value_begin(unsafe.Pointer) bool

//go:linkname __dd_iast_json_read_value_end github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONV2ReadValueEnd
//go:noescape
func __dd_iast_json_read_value_end(unsafe.Pointer)

//go:linkname __dd_iast_json_unread_buffer github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONV2UnreadBuffer
//go:noescape
func __dd_iast_json_unread_buffer(unsafe.Pointer)

//go:noinline
func __dd_iast_json_fetch(token uint8, d *decoderState) (error, bool) {
	if !__dd_iast_json_enter_fetch(token, unsafe.Pointer(d)) {
		return nil, false
	}
	return __dd_iast_json_fetch_wrapped(d), true
}

// The saved ranges are on the stack of this function: a call that is not wrapped does not pay for them. The
// deferred call runs also when the reader of the decoder panics; it does not stop the panic.
//
//go:noinline
func __dd_iast_json_fetch_wrapped(d *decoderState) error {
	var logs [405]uint64
	unread, flags := __dd_iast_json_fetch_before(unsafe.Pointer(d), unsafe.Pointer(&logs), unsafe.Sizeof(logs))
	defer __dd_iast_json_fetch_end(flags)
	err := d.fetch()
	__dd_iast_json_fetch_after(unsafe.Pointer(d), unsafe.Pointer(&logs), unread, flags)
	return err
}

func __dd_iast_json_read_value(d *Decoder) bool {
	return __dd_iast_json_read_value_begin(unsafe.Pointer(d))
}

func __dd_iast_json_read_value_done(d *Decoder) {
	__dd_iast_json_read_value_end(unsafe.Pointer(d))
}

func __dd_iast_json_before_unread_buffer(d *Decoder) {
	__dd_iast_json_unread_buffer(unsafe.Pointer(d))
}
