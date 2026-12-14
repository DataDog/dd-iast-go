// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package strings

import (
	"io"
	"unsafe"
)

//go:linkname __dd_iast_strings_ready runtime.ddiastStringsIsReady
func __dd_iast_strings_ready() bool

//go:linkname __dd_iast_strings_woven github.com/DataDog/dd-iast-go/internal/taint/propagation.stringsWoven
var __dd_iast_strings_woven bool

func init() { __dd_iast_strings_woven = true }

//go:linkname __dd_iast_strings_enter github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterText
func __dd_iast_strings_enter(uint8) bool

//go:linkname __dd_iast_strings_enter_builder github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterBuilder
//go:noescape
func __dd_iast_strings_enter_builder(uint8, unsafe.Pointer) (unsafe.Pointer, int, bool)

//go:linkname __dd_iast_strings_enter_builder_grow github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterBuilderGrow
//go:noescape
func __dd_iast_strings_enter_builder_grow(uint8, unsafe.Pointer) (unsafe.Pointer, int, bool)

//go:linkname __dd_iast_strings_builder_wrote github.com/DataDog/dd-iast-go/internal/taint/propagation.BuilderWrote
//go:noescape
func __dd_iast_strings_builder_wrote(unsafe.Pointer, int, unsafe.Pointer, int)

//go:linkname __dd_iast_strings_builder_grew github.com/DataDog/dd-iast-go/internal/taint/propagation.BuilderGrew
//go:noescape
func __dd_iast_strings_builder_grew(unsafe.Pointer, unsafe.Pointer, int)

//go:linkname __dd_iast_strings_cased github.com/DataDog/dd-iast-go/internal/taint/propagation.StringsCased
//go:noescape
func __dd_iast_strings_cased(string, string, bool)

//go:linkname __dd_iast_strings_mapped github.com/DataDog/dd-iast-go/internal/taint/propagation.StringsMapped
//go:noescape
func __dd_iast_strings_mapped(string, string, int)

//go:linkname __dd_iast_strings_replaced github.com/DataDog/dd-iast-go/internal/taint/propagation.StringsReplaced
//go:noescape
func __dd_iast_strings_replaced(string, string)

//go:linkname __dd_iast_strings_replacer_wrote github.com/DataDog/dd-iast-go/internal/taint/propagation.ReplacerWrote
//go:noescape
func __dd_iast_strings_replacer_wrote(io.Writer, int, string)

// The 3 functions below are the hooked functions of this package. A direct call from a hook makes the function
// recursive for the compiler, which then moves each input string to the heap. The compiler does not see that the
// result can be the input: each hook returns its own input in that case, so that it has the escape summary of
// the hooked function.

//go:linkname __dd_iast_strings_original_to_upper strings.ToUpper
//go:noescape
func __dd_iast_strings_original_to_upper(string) string

//go:linkname __dd_iast_strings_original_to_lower strings.ToLower
//go:noescape
func __dd_iast_strings_original_to_lower(string) string

//go:linkname __dd_iast_strings_original_map strings.Map
//go:noescape
func __dd_iast_strings_original_map(func(rune) rune, string) string

//go:noinline
func __dd_iast_strings_write(token uint8, b *Builder, p []byte) (int, bool) {
	_, size, ok := __dd_iast_strings_enter_builder(token, unsafe.Pointer(b))
	if !ok {
		return 0, false
	}
	n, _ := b.Write(p)
	__dd_iast_strings_builder_wrote(unsafe.Pointer(b), size, unsafe.Pointer(unsafe.SliceData(p)), len(p))
	return n, true
}

//go:noinline
func __dd_iast_strings_write_string(token uint8, b *Builder, s string) (int, bool) {
	_, size, ok := __dd_iast_strings_enter_builder(token, unsafe.Pointer(b))
	if !ok {
		return 0, false
	}
	n, _ := b.WriteString(s)
	__dd_iast_strings_builder_wrote(unsafe.Pointer(b), size, unsafe.Pointer(unsafe.StringData(s)), len(s))
	return n, true
}

//go:noinline
func __dd_iast_strings_grow(token uint8, b *Builder, n int) bool {
	data, size, ok := __dd_iast_strings_enter_builder_grow(token, unsafe.Pointer(b))
	if !ok {
		return false
	}
	b.grow(n)
	__dd_iast_strings_builder_grew(unsafe.Pointer(b), data, size)
	return true
}

//go:noinline
func __dd_iast_strings_to_upper(token uint8, s string) (string, bool) {
	if !__dd_iast_strings_enter(token) {
		return "", false
	}
	result := __dd_iast_strings_original_to_upper(s)
	__dd_iast_strings_cased(result, s, true)
	if len(result) == len(s) && unsafe.StringData(result) == unsafe.StringData(s) {
		return s, true
	}
	return result, true
}

//go:noinline
func __dd_iast_strings_to_lower(token uint8, s string) (string, bool) {
	if !__dd_iast_strings_enter(token) {
		return "", false
	}
	result := __dd_iast_strings_original_to_lower(s)
	__dd_iast_strings_cased(result, s, false)
	if len(result) == len(s) && unsafe.StringData(result) == unsafe.StringData(s) {
		return s, true
	}
	return result, true
}

//go:noinline
func __dd_iast_strings_map(token uint8, mapping func(rune) rune, s string) (string, bool) {
	if !__dd_iast_strings_enter(token) {
		return "", false
	}
	// first is the number of the first call that returns another rune than its input.
	calls, first := 0, -1
	result := __dd_iast_strings_original_map(func(c rune) rune {
		r := mapping(c)
		if first < 0 && r != c {
			first = calls
		}
		calls++
		return r
	}, s)
	__dd_iast_strings_mapped(result, s, first)
	if len(result) == len(s) && unsafe.StringData(result) == unsafe.StringData(s) {
		return s, true
	}
	return result, true
}

//go:noinline
func __dd_iast_strings_replace(token uint8, r *Replacer, s string) (string, bool) {
	if !__dd_iast_strings_enter(token) {
		return "", false
	}
	result := r.Replace(s)
	__dd_iast_strings_replaced(result, s)
	return result, true
}

//go:noinline
func __dd_iast_strings_replacer_write(token uint8, r *Replacer, w io.Writer, s string) (int, error, bool) {
	if !__dd_iast_strings_enter(token) {
		return 0, nil, false
	}
	n, err := r.WriteString(w, s)
	__dd_iast_strings_replacer_wrote(w, n, s)
	return n, err, true
}
