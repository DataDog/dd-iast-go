// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"os"
	"runtime"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

var bytesResult []byte
var runesResult []rune
var sourceBytes []byte
var sourceRunes []rune
var stringResult string
var intResult int

//go:noinline
func concat(a, b string) { stringResult = a + b }

//go:noinline
func concatBytes(a, b string) { bytesResult = []byte(a + b) }

//go:noinline
func bytesToString(a []byte) { stringResult = string(a) }

//go:noinline
func stringToBytes(a string) { bytesResult = []byte(a) }

//go:noinline
func stringToRunes(a string) { runesResult = []rune(a) }

//go:noinline
func runesToString(a []rune) { stringResult = string(a) }

//go:noinline
func grow(a []byte) { bytesResult = append(a, 1) }

//go:noinline
func growBuffer(a []byte) {
	for i := 0; i < 2; i++ {
		a = append(a, 1)
	}
	intResult = cap(a)
	bytesResult = a
}

func verify(hook uint32, pattern uint64) {
	if knobs.HookCounts(true, hook) == 0 || knobs.HookWord(0, false) != pattern {
		os.Exit(int(10 + hook))
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "ranges" {
		checkRanges()
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "alloc" {
		checkAllocations(os.Args[2])
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "unsafe" {
		checkUnsafe(os.Args[2])
		return
	}
	if !heapranges.Enabled() || knobs.HookWord == nil || knobs.HookCounts == nil || knobs.HookReady == nil {
		os.Exit(1)
	}
	sourceBytes = make([]byte, 64)
	data := sourceBytes
	for i := range data {
		data[i] = 'a'
	}
	sourceRunes = make([]rune, 32)
	runes := sourceRunes
	for i := range runes {
		runes[i] = 'b'
	}
	if !heapranges.Set(unsafe.Pointer(&data[0]), uintptr(len(data)), 1, heapranges.Immutable) || //nolint:gosec // The pointer and length describe data.
		!heapranges.Set(unsafe.Pointer(&runes[0]), uintptr(len(runes))*4, 1, heapranges.Immutable) { //nolint:gosec // Each rune occupies four bytes.

		os.Exit(2)
	}
	text := unsafe.String(&data[0], len(data)) //nolint:gosec // The string refers to the live data slice.
	clean := "clean source"
	const pattern = uint64(0x005a123456789abc)
	knobs.HookWord(pattern|3<<56, true)
	if !knobs.HookReady(1) || knobs.HookWord(0, false) != pattern|3<<56 {
		os.Exit(3)
	}
	knobs.HookWord(pattern, true)
	knobs.HookCounts(true, 0)
	concat(clean, clean)
	concatBytes(clean, clean)
	bytesToString([]byte(clean))
	stringToBytes(clean)
	stringToRunes(clean)
	runesToString([]rune(clean))
	grow([]byte(clean))
	growBuffer([]byte(clean))
	for i := uint32(1); i <= 7; i++ {
		if knobs.HookCounts(true, i) != 0 {
			os.Exit(4)
		}
	}
	if knobs.HookWord(0, false) != pattern {
		os.Exit(5)
	}
	concat(text, clean)
	verify(1, pattern)
	concatBytes(text, clean)
	verify(2, pattern)
	bytesToString(data)
	verify(3, pattern)
	stringToBytes(text)
	verify(4, pattern)
	stringToRunes(text)
	verify(5, pattern)
	runesToString(runes)
	verify(6, pattern)
	grow(data[:len(data):len(data)])
	verify(7, pattern)
	before := knobs.HookCounts(true, 7)
	growBuffer(data[:2:2])
	if knobs.HookCounts(true, 7) != before+1 || knobs.HookWord(0, false) != pattern {
		os.Exit(18)
	}
	knobs.HookCounts(false, 0)
	knobs.HookWord(0, true)
	runtime.KeepAlive(data)
	runtime.KeepAlive(runes)
	runtime.KeepAlive(bytesResult)
	runtime.KeepAlive(runesResult)
	runtime.KeepAlive(stringResult)
	runtime.KeepAlive(intResult)
}
