// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package semantics

import (
	"fmt"
	"io"
	"runtime"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

var source []byte
var result string

//go:noinline
func concat(a, b string) string { return a + b }

//go:noinline
func convertString(b []byte) string { return string(b) }

//go:noinline
func convertBytes(s string) []byte { return []byte(s) }

func bounds(s string) (message any) {
	defer func() { message = recover() }()
	result = s[:1000]
	return nil
}

func Run(out, diagnostic io.Writer) {
	source = make([]byte, 2000)
	for i := range source {
		source[i] = 'a'
	}
	p := unsafe.Pointer(unsafe.SliceData(source)) //nolint:gosec // The source remains live throughout the program.
	if heapranges.Enabled() && !heapranges.Set(p, uintptr(len(source)), 1, heapranges.Immutable) {
		_, _ = fmt.Fprintln(diagnostic, "semantics: could not taint source")
		return
	}
	a := unsafe.String(&source[0], len(source)) //nolint:gosec // The source remains live throughout the program.
	b := "b"
	const n = len([1]string{a + b})
	var nilPointer *string
	const m = len([1]string{*nilPointer + b})
	_, _ = fmt.Fprintf(out, "array lengths: %d %d\n", n, m)
	_, _ = fmt.Fprintf(out, "large slice: %v %d\n", bounds(a), len(result))
	_, _ = fmt.Fprintf(out, "small slice: %v\n", bounds(a[:10]))
	var order string
	f := func() string { order += "f"; return a[:16] }
	g := func() string { order += "g"; return b }
	joined := concat(f(), g())
	_, _ = fmt.Fprintf(out, "evaluation: %s %d\n", order, len(joined))
	if heapranges.Enabled() && heapranges.Any(unsafe.Pointer(unsafe.StringData(joined)), uintptr(len(joined))) { //nolint:gosec // The result remains live during the check.
		_, _ = fmt.Fprintln(diagnostic, "semantics: tainted")
	}
	loop := ""
	for i := 0; i < 3; i++ {
		loop += b
	}
	_, _ = fmt.Fprintf(out, "addition loop: %s\n", loop)
	bytes := []byte{'x', 'y'}
	text := convertString(bytes)
	bytes[0] = 'z'
	copyBytes := convertBytes("xy")
	copyBytes[0] = 'z'
	_, _ = fmt.Fprintf(out, "copies: %s %s\n", text, copyBytes)
	runtime.KeepAlive(source)
}
