// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore && goexperiment.jsonv2

package json

import "unsafe"

//go:linkname __dd_iast_json_ready runtime.ddiastJSONV2IsReady
func __dd_iast_json_ready() bool

//go:linkname __dd_iast_json_enter_string github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterJSONV2String
//go:noescape
func __dd_iast_json_enter_string(uint8, unsafe.Pointer, int) bool

//go:linkname __dd_iast_json_string github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONV2String
//go:noescape
func __dd_iast_json_string(unsafe.Pointer, int, string) string

//go:linkname __dd_iast_json_unmarshal github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONV2Unmarshal
//go:noescape
func __dd_iast_json_unmarshal(unsafe.Pointer, int, any) bool

//go:linkname __dd_iast_json_expose github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONV2Expose
//go:noescape
func __dd_iast_json_expose(unsafe.Pointer)

//go:linkname __dd_iast_json_enter_object github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterJSONV2Object
func __dd_iast_json_enter_object(uint8) bool

//go:linkname __dd_iast_json_object_key github.com/DataDog/dd-iast-go/internal/taint/propagation.JSONV2ObjectKey
func __dd_iast_json_object_key(string) (string, bool)

//go:noinline
func __dd_iast_json_make_string(token uint8, c *stringCache, b []byte) (string, bool) {
	data := unsafe.Pointer(unsafe.SliceData(b))
	if !__dd_iast_json_enter_string(token, data, len(b)) {
		return "", false
	}
	return __dd_iast_json_string(data, len(b), makeString(c, b)), true
}

// The unmarshal functions of the options are code of the application, like the unmarshal methods of the
// destination type.
func __dd_iast_json_before_unmarshal(in []byte, out any, opts []Options) {
	data := unsafe.Pointer(unsafe.SliceData(in))
	if !__dd_iast_json_unmarshal(data, len(in), out) {
		return
	}
	for _, option := range opts {
		if functions, _ := GetOption(option, WithUnmarshalers); functions != nil {
			__dd_iast_json_expose(data)
			return
		}
	}
}

// A key that the loop adds has no range: the loop does not replace it again.
func __dd_iast_json_object_keys(object map[string]any) {
	for name, value := range object {
		if key, replace := __dd_iast_json_object_key(name); replace {
			delete(object, name)
			object[key] = value
		}
	}
}
