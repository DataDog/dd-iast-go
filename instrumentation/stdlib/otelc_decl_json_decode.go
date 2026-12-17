// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package json

import "unsafe"

// The hook of (*Decoder).Decode is in each build of encoding/json. Its flag is on only in a build that has
// the second implementation.
//
//go:linkname __dd_iast_json_decode_ready runtime.ddiastJSONV2IsReady
func __dd_iast_json_decode_ready() bool

//go:linkname __dd_iast_json_decode_begin github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONV2DecodeBegin
//go:noescape
func __dd_iast_json_decode_begin(unsafe.Pointer) (uintptr, bool)

//go:linkname __dd_iast_json_decode_end github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONV2DecodeEnd
func __dd_iast_json_decode_end(uintptr)

func __dd_iast_json_decode(dec *Decoder) (uintptr, bool) {
	return __dd_iast_json_decode_begin(unsafe.Pointer(dec))
}
