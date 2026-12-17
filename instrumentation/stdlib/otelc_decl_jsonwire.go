// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore && goexperiment.jsonv2

package jsonwire

import "unsafe"

//go:linkname __dd_iast_json_ready runtime.ddiastJSONV2IsReady
func __dd_iast_json_ready() bool

//go:linkname __dd_iast_json_enter_unquote github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterJSONV2Unquote
//go:noescape
func __dd_iast_json_enter_unquote(uint8, unsafe.Pointer, int, unsafe.Pointer, int) bool

//go:linkname __dd_iast_json_unquoted github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONV2Unquoted
//go:noescape
func __dd_iast_json_unquoted(unsafe.Pointer, int, unsafe.Pointer, int, bool)

//go:noinline
func __dd_iast_json_append_unquote(token uint8, dst, src []byte) ([]byte, error, bool) {
	data := unsafe.Pointer(unsafe.SliceData(src))
	var room unsafe.Pointer
	if cap(dst) > len(dst) {
		room = unsafe.Add(unsafe.Pointer(unsafe.SliceData(dst)), len(dst))
	}
	if !__dd_iast_json_enter_unquote(token, data, len(src), room, cap(dst)-len(dst)) {
		return nil, nil, false
	}
	v, err := AppendUnquote(dst, src)
	if len(v) > len(dst) {
		fresh := cap(dst) == 0 || unsafe.SliceData(v) != unsafe.SliceData(dst)
		__dd_iast_json_unquoted(data, len(src), unsafe.Add(unsafe.Pointer(unsafe.SliceData(v)), len(dst)), len(v)-len(dst), fresh)
	}
	return v, err, true
}
