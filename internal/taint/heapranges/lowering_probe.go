// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"runtime"
	"unsafe"
)

var loweringProbeBytes *[64]byte
var loweringProbeRunes *[16]rune
var loweringProbeCap int

//go:noinline
func loweringProbeConcat(a, b string) string { return a + b }

//go:noinline
func loweringProbeConcatBytes(a, b string) []byte { return []byte(a + b) }

//go:noinline
func loweringProbeByteString(a []byte) string { return string(a) }

//go:noinline
func loweringProbeStringBytes(a string) []byte { return []byte(a) }

//go:noinline
func loweringProbeStringRunes(a string) []rune { return []rune(a) }

//go:noinline
func loweringProbeRuneString(a []rune) string { return string(a) }

//go:noinline
func loweringProbeGrow(a []byte) []byte { return append(a, 1) }

//go:noinline
func loweringProbeGrowBuffer(a []byte) []byte {
	for i := 0; i < 2; i++ {
		a = append(a, 1)
	}
	loweringProbeCap = cap(a)
	return a
}

func loweringProbeRanges(p unsafe.Pointer, n uintptr, offset, length uint32, origin Origin) bool {
	var buf [MaxRanges]Range
	ranges := Ranges(p, n, buf[:])
	return len(ranges) == 1 && ranges[0].Off == offset && ranges[0].Len == length && ranges[0].Origin == origin
}

func runLoweringProbe() (reason string) {
	defer func() {
		if loweringProbeBytes != nil {
			Clear(unsafe.Pointer(loweringProbeBytes), 64) //nolint:gosec // The object remains live during the call.
		}
		if loweringProbeRunes != nil {
			Clear(unsafe.Pointer(loweringProbeRunes), 64) //nolint:gosec // The object remains live during the call.
		}
		loweringProbeBytes = nil
		loweringProbeRunes = nil
		if recover() != nil {
			reason = "lowering probe: panic"
		}
	}()
	if probeFailure == "loweringpanic" {
		panic("lowering probe")
	}
	loweringProbeBytes = new([64]byte)
	for i := 0; i < 16; i++ {
		loweringProbeBytes[i] = 'a'
	}
	p := unsafe.Pointer(loweringProbeBytes) //nolint:gosec // The object remains live during the probe.
	const origin Origin = 1
	if probeFailure == "source" || !Set(p, 16, origin, Immutable) {
		return "lowering probe: source"
	}
	loweringProbeRunes = new([16]rune)
	for i := range loweringProbeRunes {
		loweringProbeRunes[i] = 'a'
	}
	rp := unsafe.Pointer(loweringProbeRunes) //nolint:gosec // The object remains live during the probe.
	if !Set(rp, 64, origin, Immutable) {
		return "lowering probe: source"
	}
	s := unsafe.String(&loweringProbeBytes[0], 16) //nolint:gosec // The object remains live during the probe.
	result := loweringProbeConcat("x", s)
	if probeFailure == "concat" || !loweringProbeRanges(unsafe.Pointer(unsafe.StringData(result)), uintptr(len(result)), 1, 16, origin) { //nolint:gosec // The result remains live during the call.
		return "lowering probe: concat"
	}
	bytes := loweringProbeConcatBytes("x", s)
	if probeFailure == "concatbytes" || !loweringProbeRanges(unsafe.Pointer(unsafe.SliceData(bytes)), uintptr(len(bytes)), 1, 16, 0) { //nolint:gosec // The result remains live during the call.
		return "lowering probe: concatbytes"
	}
	result = loweringProbeByteString(loweringProbeBytes[:16])
	if probeFailure == "bytestring" || !loweringProbeRanges(unsafe.Pointer(unsafe.StringData(result)), uintptr(len(result)), 0, 16, origin) { //nolint:gosec // The result remains live during the call.
		return "lowering probe: bytestring"
	}
	bytes = loweringProbeStringBytes(s)
	if probeFailure == "stringbytes" || !loweringProbeRanges(unsafe.Pointer(unsafe.SliceData(bytes)), uintptr(len(bytes)), 0, 16, 0) { //nolint:gosec // The result remains live during the call.
		return "lowering probe: stringbytes"
	}
	runes := loweringProbeStringRunes(s)
	if probeFailure == "stringrunes" || !loweringProbeRanges(unsafe.Pointer(unsafe.SliceData(runes)), uintptr(len(runes))*4, 0, 64, 0) { //nolint:gosec // The result remains live during the call.
		return "lowering probe: stringrunes"
	}
	result = loweringProbeRuneString(loweringProbeRunes[:16])
	if probeFailure == "runestring" || !loweringProbeRanges(unsafe.Pointer(unsafe.StringData(result)), uintptr(len(result)), 0, 16, origin) { //nolint:gosec // The result remains live during the call.
		return "lowering probe: runestring"
	}
	bytes = loweringProbeGrow(loweringProbeBytes[:16:16])
	if probeFailure == "grow" || !loweringProbeRanges(unsafe.Pointer(unsafe.SliceData(bytes)), uintptr(len(bytes)), 0, 16, 0) { //nolint:gosec // The result remains live during the call.
		return "lowering probe: grow"
	}
	bytes = loweringProbeGrowBuffer(loweringProbeBytes[:16:16])
	if probeFailure == "growbuf" || loweringProbeCap < len(bytes) || !loweringProbeRanges(unsafe.Pointer(unsafe.SliceData(bytes)), uintptr(len(bytes)), 0, 16, 0) { //nolint:gosec // The result remains live during the call.
		return "lowering probe: growbuf"
	}
	runtime.KeepAlive(loweringProbeBytes)
	runtime.KeepAlive(loweringProbeRunes)
	return ""
}
