// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func checkUnsafe(name string) {
	if !heapranges.Enabled() || knobs.UnsafeContext == nil || !heapranges.StartOwner(3, 5) || !heapranges.AttachSnapshotArea(3, 5) {
		os.Exit(1)
	}
	defer heapranges.EndOwner(3, 5)
	owner := heapranges.OwnerOf(3, 5)
	origin := heapranges.Origin(uint64(owner) | 1<<46)
	knobs.SetHookOwner(uint64(owner))
	defer knobs.SetHookOwner(0)
	sourceBytes = make([]byte, 64)
	copy(sourceBytes, "tainted")
	if !heapranges.Set(bytePointer(sourceBytes), 7, origin, heapranges.Immutable) {
		os.Exit(2)
	}
	sourceRunes = make([]rune, 16)
	copy(sourceRunes, []rune{'t', 'a', 'i', 'n', 't', 'e', 'd'})
	if !heapranges.Set(runePointer(sourceRunes), 7*4, origin, heapranges.Immutable) {
		os.Exit(5)
	}
	s := unsafe.String(&sourceBytes[0], 7) //nolint:gosec // The source remains live during the calls.
	stringToBytes(s)
	expectRanges("unsafe positive string bytes", bytePointer(bytesResult), uintptr(len(bytesResult)), heapranges.Range{Off: 0, Len: 7, Origin: origin})
	bytesToString(sourceBytes[:7])
	expectRanges("unsafe positive bytes string", dataPointer(stringResult), uintptr(len(stringResult)), heapranges.Range{Off: 0, Len: 7, Origin: origin})
	concat(s, "!")
	expectRanges("unsafe positive concat", dataPointer(stringResult), uintptr(len(stringResult)), heapranges.Range{Off: 0, Len: 7, Origin: origin})
	concatBytes(s, "!")
	expectRanges("unsafe positive concat bytes", bytePointer(bytesResult), uintptr(len(bytesResult)), heapranges.Range{Off: 0, Len: 7, Origin: origin})
	stringToRunes(s)
	expectRanges("unsafe positive string runes", runePointer(runesResult), uintptr(len(runesResult))*4, heapranges.Range{Off: 0, Len: 28, Origin: origin})
	runesToString(sourceRunes[:7])
	expectRanges("unsafe positive runes string", dataPointer(stringResult), uintptr(len(stringResult)), heapranges.Range{Off: 0, Len: 7, Origin: origin})
	growBuffer(sourceBytes[:7:7])
	expectRanges("unsafe positive grow buffer", bytePointer(bytesResult), uintptr(len(bytesResult)), heapranges.Range{Off: 0, Len: 7, Origin: origin})
	var mode uint32
	switch name {
	case "g0":
		mode = 1
	case "signal-stack":
		mode = 2
	case "lock-held":
		mode = 3
	case "mallocgc":
		mode = 4
	case "mallocing-only":
		mode = 5
	default:
		os.Exit(3)
	}
	if !knobs.UnsafeContext(s, sourceRunes[:7], mode) {
		fmt.Fprintf(os.Stderr, "%s: unsafe context failed\n", name)
		os.Exit(4)
	}
	runtime.KeepAlive(sourceBytes)
}
