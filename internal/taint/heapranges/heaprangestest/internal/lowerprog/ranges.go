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

func failRange(name string, got []heapranges.Range, want []heapranges.Range) {
	fmt.Fprintf(os.Stderr, "%s: got %+v; want %+v\n", name, got, want)
	os.Exit(1)
}

func expectRanges(name string, p unsafe.Pointer, n uintptr, want ...heapranges.Range) {
	var buf [heapranges.MaxRanges]heapranges.Range
	got := heapranges.Ranges(p, n, buf[:])
	if len(got) != len(want) {
		failRange(name, got, want)
	}
	for i := range want {
		if got[i].Off != want[i].Off || got[i].Len != want[i].Len || got[i].Origin != want[i].Origin {
			failRange(name, got, want)
		}
	}
}

type namedBytes []byte
type namedString string

var pointerResult []*byte
var unicodeResult []byte
var exposedSource []byte

//go:noinline
func genericGrow[T ~[]byte](a T) T { return append(a, 1) }

//go:noinline
func genericConcat[T ~string](a T) T { return a + "!" }

//go:noinline
func growPointers(a []*byte) { pointerResult = append(a, nil) }

//go:noinline
func growRunes(a []rune) { runesResult = append(a, 'z') }

//go:noinline
func growEmpty(a []struct{}) []struct{} { return append(a, struct{}{}) }

func dataPointer(s string) unsafe.Pointer { return unsafe.Pointer(unsafe.StringData(s)) } //nolint:gosec // The caller keeps the string alive.
func bytePointer(s []byte) unsafe.Pointer { return unsafe.Pointer(unsafe.SliceData(s)) }  //nolint:gosec // The caller keeps the slice alive.
func runePointer(s []rune) unsafe.Pointer { return unsafe.Pointer(unsafe.SliceData(s)) }  //nolint:gosec // The caller keeps the slice alive.

func checkRuneRanges(originA, originB heapranges.Origin) {
	if knobs.SetRuneLength == nil || knobs.SetRuneGate == nil || knobs.Gate == nil || knobs.SetGate == nil ||
		knobs.ReadEntry == nil || knobs.PoisonEntry == nil || !heapranges.StartOwner(4, 6) {
		os.Exit(14)
	}
	defer heapranges.EndOwner(4, 6)
	foreign := heapranges.Origin(uint64(heapranges.OwnerOf(4, 6)) | 3<<46)
	unicodeResult = make([]byte, 64)
	unicode := unicodeResult
	copy(unicode, "A€😀\xffZ")
	p := bytePointer(unicode)
	for _, test := range []struct {
		offset uintptr
		origin heapranges.Origin
	}{{1, originA}, {2, originB}, {4, originA}, {5, foreign}, {8, originB}} {
		if !heapranges.Set(unsafe.Add(p, test.offset), 1, test.origin, heapranges.Immutable) {
			fmt.Fprintf(os.Stderr, "set unicode range %d failed\n", test.offset)
			os.Exit(15)
		}
	}
	text := unsafe.String(&unicode[0], 10) //nolint:gosec // The source remains live during conversion.
	stringToRunes(text)
	if len(runesResult) != 5 || runesResult[3] != '\ufffd' {
		os.Exit(16)
	}
	expectRanges("string runes", runePointer(runesResult), uintptr(len(runesResult))*4, heapranges.Range{Off: 4, Len: 4, Origin: originA}, heapranges.Range{Off: 8, Len: 4}, heapranges.Range{Off: 12, Len: 4, Origin: originB})
	sourceRunes = make([]rune, 16)
	copy(sourceRunes, []rune{'A', '€', '😀', 'x'})
	rp := runePointer(sourceRunes)
	if !heapranges.Set(unsafe.Add(rp, 4), 4, originA, heapranges.Immutable) || !heapranges.Set(unsafe.Add(rp, 8), 4, originB, heapranges.Immutable) {
		os.Exit(17)
	}
	runesToString(sourceRunes[:4])
	expectRanges("runes string", dataPointer(stringResult), uintptr(len(stringResult)), heapranges.Range{Off: 1, Len: 3, Origin: originA}, heapranges.Range{Off: 4, Len: 4, Origin: originB})
	// Ranges reports nothing while the gate is tripped, so read the stored entry.
	for stage := uint32(1); stage <= 2; stage++ {
		knobs.SetRuneGate(stage)
		stringToRunes(text)
		tripped := knobs.Gate() == 3
		knobs.SetGate(1)
		if !tripped || knobs.ReadEntry(runePointer(runesResult)) != 0 {
			fmt.Fprintf(os.Stderr, "string runes wrote ranges after the gate tripped at stage %d (tripped=%t)\n", stage, tripped)
			os.Exit(25)
		}
		runesToString(sourceRunes[:4])
		tripped = knobs.Gate() == 3
		knobs.SetGate(1)
		if !tripped || knobs.ReadEntry(dataPointer(stringResult)) != 0 {
			fmt.Fprintf(os.Stderr, "runes string wrote ranges after the gate tripped at stage %d (tripped=%t)\n", stage, tripped)
			os.Exit(26)
		}
	}
	knobs.SetRuneGate(0)
	knobs.SetRuneLength(true)
	runesToString(sourceRunes[:4])
	knobs.SetRuneLength(false)
	expectRanges("runes changed length", dataPointer(stringResult), uintptr(len(stringResult)), heapranges.Range{Off: 0, Len: 9, Origin: 1 << 54})
	poisonBytes := make([]byte, 64)
	copy(poisonBytes, "ab")
	if _, _, ok := knobs.PoisonEntry(bytePointer(poisonBytes)); !ok {
		os.Exit(18)
	}
	poisonText := unsafe.String(&poisonBytes[0], 2) //nolint:gosec // The source remains live during conversion.
	stringToRunes(poisonText)
	expectRanges("poison string", runePointer(runesResult), uintptr(len(runesResult))*4, heapranges.Range{Off: 0, Len: 8, Origin: 1 << 54})
	poisonRunes := make([]rune, 16)
	poisonRunes[0], poisonRunes[1] = 'a', 'b'
	if _, _, ok := knobs.PoisonEntry(runePointer(poisonRunes)); !ok {
		os.Exit(19)
	}
	runesToString(poisonRunes[:2])
	expectRanges("poison runes", dataPointer(stringResult), uintptr(len(stringResult)), heapranges.Range{Off: 0, Len: 2, Origin: 1 << 54})
	largeBytes := make([]byte, 65540)
	for i := range largeBytes {
		largeBytes[i] = 'x'
	}
	if !heapranges.Set(bytePointer(largeBytes), 1, originA, heapranges.Immutable) {
		os.Exit(20)
	}
	largeText := unsafe.String(&largeBytes[0], len(largeBytes)) //nolint:gosec // The source stays live until after conversion.
	stringToRunes(largeText)
	tail := unsafe.Add(runePointer(runesResult), (len(runesResult)-1)*4)
	expectRanges("large string tail", tail, 4, heapranges.Range{Len: 4, Origin: 1 << 54})
	largeRunes := make([]rune, 16386)
	for i := range largeRunes {
		largeRunes[i] = 'x'
	}
	if !heapranges.Set(runePointer(largeRunes), 4, originA, heapranges.Immutable) {
		os.Exit(21)
	}
	runesToString(largeRunes)
	tail = unsafe.Add(dataPointer(stringResult), len(stringResult)-1)
	expectRanges("large rune tail", tail, 1, heapranges.Range{Len: 1, Origin: 1 << 54})
	runtime.KeepAlive(largeBytes)
	runtime.KeepAlive(largeRunes)
	runtime.KeepAlive(unicode)
	runtime.KeepAlive(poisonBytes)
	runtime.KeepAlive(poisonRunes)
}

func checkRanges() {
	if !heapranges.Enabled() || knobs.SetHookOwner == nil || knobs.OnStack == nil || knobs.StackConcat == nil {
		os.Exit(2)
	}
	if !knobs.StackConcat() {
		fmt.Fprintln(os.Stderr, "stack concatenation did not return heap data")
		os.Exit(7)
	}
	if !heapranges.StartOwner(3, 5) || !heapranges.AttachSnapshotArea(3, 5) {
		os.Exit(3)
	}
	defer heapranges.EndOwner(3, 5)
	owner := heapranges.OwnerOf(3, 5)
	originA := heapranges.Origin(uint64(owner) | 1<<46)
	originB := heapranges.Origin(uint64(owner) | 2<<46)
	knobs.SetHookOwner(uint64(owner))
	defer knobs.SetHookOwner(0)
	if !knobs.CleanStackGrow() {
		fmt.Fprintln(os.Stderr, "clean grow buffer did not stay on the stack")
		os.Exit(13)
	}
	sourceBytes = make([]byte, 16)
	copy(sourceBytes, "abcdefghijklmnop")
	p := bytePointer(sourceBytes)
	if !heapranges.Set(unsafe.Add(p, 1), 2, originA, heapranges.Immutable) ||
		!heapranges.Set(unsafe.Add(p, 4), 2, originB, heapranges.Immutable) {
		os.Exit(4)
	}
	s := unsafe.String(&sourceBytes[0], 16) //nolint:gosec // The source remains live until the end of the test.
	concat("x", s)
	expectRanges("concat", dataPointer(stringResult), uintptr(len(stringResult)), heapranges.Range{Off: 2, Len: 2, Origin: originA}, heapranges.Range{Off: 5, Len: 2, Origin: originB})
	concat(s, "")
	if dataPointer(stringResult) != p {
		fmt.Fprintln(os.Stderr, "concat did not keep the source alias")
		os.Exit(5)
	}
	expectRanges("concat alias", dataPointer(stringResult), uintptr(len(stringResult)), heapranges.Range{Off: 1, Len: 2, Origin: originA}, heapranges.Range{Off: 4, Len: 2, Origin: originB})
	exposedSource = make([]byte, 16)
	exposed := exposedSource
	copy(exposed, "abcdefghijklmnop")
	if !heapranges.Set(bytePointer(exposed), 8, originA, heapranges.Exposed) {
		os.Exit(22)
	}
	exposedString := unsafe.String(&exposed[0], len(exposed)) //nolint:gosec // The source remains live during the test.
	knobs.HookCounts(true, 0)
	concat(exposedString, "")
	if dataPointer(stringResult) != bytePointer(exposed) || knobs.HookCounts(true, 8) != 0 {
		fmt.Fprintln(os.Stderr, "exposed alias was copied")
		os.Exit(23)
	}
	knobs.HookCounts(false, 0)
	expectRanges("concat exposed alias", dataPointer(stringResult), uintptr(len(stringResult)), heapranges.Range{Len: 8, Origin: originA})
	runtime.KeepAlive(exposed)
	concatBytes("x", s)
	expectRanges("concat bytes", bytePointer(bytesResult), uintptr(len(bytesResult)), heapranges.Range{Off: 2, Len: 2, Origin: originA}, heapranges.Range{Off: 5, Len: 2, Origin: originB})
	bytesToString(sourceBytes)
	expectRanges("byte string", dataPointer(stringResult), uintptr(len(stringResult)), heapranges.Range{Off: 1, Len: 2, Origin: originA}, heapranges.Range{Off: 4, Len: 2, Origin: originB})
	stringToBytes(s)
	expectRanges("string bytes", bytePointer(bytesResult), uintptr(len(bytesResult)), heapranges.Range{Off: 1, Len: 2, Origin: originA}, heapranges.Range{Off: 4, Len: 2, Origin: originB})
	knobs.SetHookOwner(0)
	stringToBytes(s)
	expectRanges("string bytes without owner", bytePointer(bytesResult), uintptr(len(bytesResult)), heapranges.Range{Off: 1, Len: 2}, heapranges.Range{Off: 4, Len: 2})
	knobs.SetHookOwner(uint64(owner))
	grow(sourceBytes[:6:6])
	expectRanges("grow", bytePointer(bytesResult), uintptr(len(bytesResult)), heapranges.Range{Off: 1, Len: 2, Origin: originA}, heapranges.Range{Off: 4, Len: 2, Origin: originB})
	sourceRunes = []rune("abcd")
	growSource := sourceRunes
	if !heapranges.Set(runePointer(growSource), 8, originA, heapranges.Immutable) {
		os.Exit(24)
	}
	growRunes(growSource[:4:4])
	expectRanges("grow runes", runePointer(runesResult), uintptr(len(runesResult))*4, heapranges.Range{Len: 8, Origin: originA})
	runtime.KeepAlive(growSource)
	knobs.HookCounts(true, 0)
	growBuffer(sourceBytes[:2:2])
	if knobs.HookCounts(true, 8) != 1 || knobs.OnStack(bytePointer(bytesResult)) {
		fmt.Fprintln(os.Stderr, "grow buffer did not copy once to the heap")
		os.Exit(6)
	}
	knobs.HookCounts(false, 0)
	expectRanges("grow buffer", bytePointer(bytesResult), uintptr(len(bytesResult)), heapranges.Range{Off: 1, Len: 1, Origin: originA})
	large := make([]byte, 64)
	copy(large, sourceBytes)
	if !heapranges.Set(bytePointer(large), 2, originA, heapranges.Immutable) {
		os.Exit(8)
	}
	knobs.HookCounts(true, 0)
	growBuffer(large[:len(large):len(large)])
	if knobs.HookCounts(true, 8) != 1 || knobs.OnStack(bytePointer(bytesResult)) {
		fmt.Fprintln(os.Stderr, "large grow buffer did not copy once to the heap")
		os.Exit(9)
	}
	knobs.HookCounts(false, 0)
	expectRanges("large grow buffer", bytePointer(bytesResult), uintptr(len(bytesResult)), heapranges.Range{Off: 0, Len: 2, Origin: originA})
	bytesResult = genericGrow(namedBytes(sourceBytes[:6:6]))
	expectRanges("generic grow", bytePointer(bytesResult), uintptr(len(bytesResult)), heapranges.Range{Off: 1, Len: 2, Origin: originA}, heapranges.Range{Off: 4, Len: 2, Origin: originB})
	stringResult = string(genericConcat(namedString(s)))
	expectRanges("generic concat", dataPointer(stringResult), uintptr(len(stringResult)), heapranges.Range{Off: 1, Len: 2, Origin: originA}, heapranges.Range{Off: 4, Len: 2, Origin: originB})
	pointerResult = make([]*byte, 1)
	pointerResult[0] = &sourceBytes[0]
	if !heapranges.Set(unsafe.Pointer(&pointerResult[0]), unsafe.Sizeof(pointerResult[0]), originA, heapranges.Immutable) { //nolint:gosec // The pointer refers to the slice backing array.
		os.Exit(10)
	}
	knobs.HookCounts(true, 0)
	growPointers(pointerResult[:1:1])
	if knobs.HookCounts(true, 7) != 0 || pointerResult[0] != &sourceBytes[0] {
		fmt.Fprintln(os.Stderr, "pointer slice took the heap taint path")
		os.Exit(11)
	}
	grow(nil)
	_ = growEmpty(make([]struct{}, 1))
	if knobs.HookCounts(true, 7) != 0 {
		fmt.Fprintln(os.Stderr, "nil or zero-sized slice took the heap taint path")
		os.Exit(12)
	}
	knobs.HookCounts(false, 0)
	bytesToString(sourceBytes[1:2])
	expectRanges("single byte", dataPointer(stringResult), uintptr(len(stringResult)))
	checkRuneRanges(originA, originB)
	runtime.KeepAlive(sourceBytes)
}
