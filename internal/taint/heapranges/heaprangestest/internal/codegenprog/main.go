// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

var source, destination [64]byte
var ranges [heapranges.MaxRanges]heapranges.Range

func main() {
	src, dst := unsafe.Pointer(&source[0]), unsafe.Pointer(&destination[0]) //nolint:gosec // This program calls the entry points for the assembly check.
	heapranges.Set(src, 64, 1, heapranges.Immutable)
	heapranges.Copy(dst, src, 64, heapranges.Immutable, heapranges.NoOwner)
	heapranges.Map(dst, 64, nil, nil, heapranges.Immutable, heapranges.NoOwner)
	heapranges.MayHaveTaint(dst, 64)
	heapranges.Any(dst, 64)
	heapranges.Ranges(dst, 64, ranges[:0])
	heapranges.Mark(dst, 64, heapranges.SQLInjectionMark)
	heapranges.Clear(dst, 64)
}
