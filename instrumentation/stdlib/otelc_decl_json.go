// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore && !goexperiment.jsonv2

package json

import (
	"reflect"
	"unsafe"
)

//go:linkname __dd_iast_json_ready runtime.ddiastJSONIsReady
func __dd_iast_json_ready() bool

//go:linkname __dd_iast_json_woven github.com/DataDog/dd-iast-go/internal/taint/propagation.jsonWoven
var __dd_iast_json_woven bool

func init() { __dd_iast_json_woven = true }

//go:linkname __dd_iast_json_enter_refill github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterJSONRefill
//go:noescape
func __dd_iast_json_enter_refill(uint8, unsafe.Pointer) bool

//go:linkname __dd_iast_json_refill_before github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONRefillBefore
//go:noescape
func __dd_iast_json_refill_before(unsafe.Pointer, unsafe.Pointer, uintptr) (int, uint8)

//go:linkname __dd_iast_json_refill_end github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONRefillEnd
func __dd_iast_json_refill_end(uint8)

//go:linkname __dd_iast_json_refill_after github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONRefillAfter
//go:noescape
func __dd_iast_json_refill_after(unsafe.Pointer, unsafe.Pointer, int, uint8)

//go:linkname __dd_iast_json_enter_literal github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterJSONLiteral
//go:noescape
func __dd_iast_json_enter_literal(uint8, unsafe.Pointer, int) bool

//go:linkname __dd_iast_json_hide_literal github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONHideLiteral
//go:noescape
func __dd_iast_json_hide_literal(unsafe.Pointer, int, unsafe.Pointer, uintptr) bool

//go:linkname __dd_iast_json_show_literal github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONShowLiteral
//go:noescape
func __dd_iast_json_show_literal(unsafe.Pointer, int, unsafe.Pointer, bool)

//go:linkname __dd_iast_json_enter_unquote github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterJSONUnquote
//go:noescape
func __dd_iast_json_enter_unquote(uint8, unsafe.Pointer, int) bool

//go:linkname __dd_iast_json_unquoted github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONUnquoted
//go:noescape
func __dd_iast_json_unquoted(unsafe.Pointer, int, unsafe.Pointer, int, bool)

//go:linkname __dd_iast_json_enter_value_quoted github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterJSONValueQuoted
//go:noescape
func __dd_iast_json_enter_value_quoted(uint8, unsafe.Pointer) (int, bool)

//go:linkname __dd_iast_json_quoted_value github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONQuotedValue
//go:noescape
func __dd_iast_json_quoted_value(unsafe.Pointer, int, string)

//go:linkname __dd_iast_json_unmarshal github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONUnmarshal
//go:noescape
func __dd_iast_json_unmarshal(unsafe.Pointer, any)

//go:noinline
func __dd_iast_json_refill(token uint8, dec *Decoder) (error, bool) {
	if !__dd_iast_json_enter_refill(token, unsafe.Pointer(dec)) {
		return nil, false
	}
	return __dd_iast_json_refill_wrapped(dec), true
}

// The saved ranges are on the stack of this function: a call that is not wrapped does not pay for them. The
// deferred call runs also when the reader of the decoder panics; it does not stop the panic.
//
//go:noinline
func __dd_iast_json_refill_wrapped(dec *Decoder) error {
	var logs [405]uint64
	unread, flags := __dd_iast_json_refill_before(unsafe.Pointer(dec), unsafe.Pointer(&logs), unsafe.Sizeof(logs))
	defer __dd_iast_json_refill_end(flags)
	err := dec.refill()
	__dd_iast_json_refill_after(unsafe.Pointer(dec), unsafe.Pointer(&logs), unread, flags)
	return err
}

//go:noinline
func __dd_iast_json_literal_store(token uint8, d *decodeState, item []byte, v reflect.Value, fromQuoted bool) (error, bool) {
	if !__dd_iast_json_enter_literal(token, unsafe.Pointer(unsafe.SliceData(item)), len(item)) {
		return nil, false
	}
	return __dd_iast_json_literal_hidden(d, item, v, fromQuoted), true
}

// The saved ranges are on the stack of this function: only a token that must give a value with no taint pays
// for them.
//
//go:noinline
func __dd_iast_json_literal_hidden(d *decodeState, item []byte, v reflect.Value, fromQuoted bool) error {
	var log [202]uint64
	data := unsafe.Pointer(unsafe.SliceData(item))
	saved := __dd_iast_json_hide_literal(data, len(item), unsafe.Pointer(&log), unsafe.Sizeof(log))
	err := d.literalStore(item, v, fromQuoted)
	__dd_iast_json_show_literal(data, len(item), unsafe.Pointer(&log), saved)
	return err
}

// A direct call of unquoteBytes would make the function recursive for the compiler, which then moves each
// input to the heap. The compiler does not see that the result can be a part of the input: the hook returns
// that part of its own input, so that it has the escape summary of the hooked function.
//
//go:linkname __dd_iast_json_original_unquote_bytes encoding/json.unquoteBytes
//go:noescape
func __dd_iast_json_original_unquote_bytes([]byte) ([]byte, bool)

//go:noinline
func __dd_iast_json_unquote_bytes(token uint8, s []byte) ([]byte, bool, bool) {
	data := unsafe.Pointer(unsafe.SliceData(s))
	if !__dd_iast_json_enter_unquote(token, data, len(s)) {
		return nil, false, false
	}
	t, ok := __dd_iast_json_original_unquote_bytes(s)
	__dd_iast_json_unquoted(data, len(s), unsafe.Pointer(unsafe.SliceData(t)), len(t), ok)
	if len(s) >= 2 && len(t) == len(s)-2 && unsafe.Pointer(unsafe.SliceData(t)) == unsafe.Add(data, 1) {
		return s[1 : len(s)-1], ok, true
	}
	return t, ok, true
}

//go:noinline
func __dd_iast_json_value_quoted(token uint8, d *decodeState) (any, bool) {
	start, ok := __dd_iast_json_enter_value_quoted(token, unsafe.Pointer(d))
	if !ok {
		return nil, false
	}
	value := d.valueQuoted()
	if text, isString := value.(string); isString {
		__dd_iast_json_quoted_value(unsafe.Pointer(d), start, text)
	}
	return value, true
}

func __dd_iast_json_before_unmarshal(d *decodeState, v any) {
	__dd_iast_json_unmarshal(unsafe.Pointer(d), v)
}
