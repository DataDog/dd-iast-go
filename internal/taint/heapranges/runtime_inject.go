// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package runtime

import (
	ddheapatomic "internal/runtime/atomic"
	ddheapgc "internal/runtime/gc"
	ddheapmath "internal/runtime/math"
	ddheapunsafe "unsafe"
)

// Bits 56 through 63 hold the one-shot token for hooks 1 through 7.
// Counter slots 0 through 6 count those hooks; slot 7 counts heap copies.
const (
	ddiastTokenShift = 56
	ddiastTokenMask  = uint64(255) << ddiastTokenShift
)

//go:nosplit
func ddiastHookReady(hook uint64) bool {
	gp := getg()
	if gp.ddiastOwner>>ddiastTokenShift == hook {
		gp.ddiastOwner &^= ddiastTokenMask
		return false
	}
	return ddiastSafeContext(gp)
}

// ddiastCountExecuted is 1 when the telemetry verbosity is debug.
var ddiastCountExecuted ddheapatomic.Uint32

// The padding keeps the counter away from each other variable, for cache lines of 128 bytes at most.
var ddiastExecuted struct {
	_     [120]byte
	count ddheapatomic.Uint64
	_     [120]byte
}

// ddiastCountExecution counts 1 invocation of a hook in a goroutine that has a request owner. The taint test
// function of each guard calls it, and not ddiastHookReady: a guard must inline ddiastHookReady, and a call
// makes it too large for the inliner. So an invocation in a context where the hook is not ready is not counted;
// the hook does no work there.
//
//go:nosplit
//go:noinline
func ddiastCountExecution(gp *g) {
	if gp.ddiastOwner&(1<<46-1) != 0 {
		ddiastExecuted.count.Add(1)
	}
}

//go:linkname ddiastSetCountExecuted github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetExecutedCount
func ddiastSetCountExecuted(on bool) {
	if on {
		ddiastCountExecuted.Store(1)
	} else {
		ddiastCountExecuted.Store(0)
	}
}

//go:linkname ddiastExecutedCount github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenExecutedLowerings
func ddiastExecutedCount() uint64 { return ddiastExecuted.count.Load() }

//go:nosplit
func ddiastSafeContext(gp *g) bool {
	mp := gp.m
	return ddiastSafeContextValues(gp == mp.curg, mp.locks, mp.mallocing, mp.p != 0, mp.dying)
}

//go:nosplit
func ddiastSafeContextValues(current bool, locks, mallocing int32, hasP bool, dying int32) bool {
	return current && locks == 0 && mallocing == 0 && hasP && dying == 0
}

func ddiastHookOwner() uint64 {
	if owner := ddiastGoroutineOwner(); owner != 0 {
		return owner
	}
	knobs := ddiastTestKnobs.Load()
	if knobs&ddiastKnobHookOwner != 0 {
		return ddiastKnobGetHookOwner()
	}
	return 0
}

func ddiastKnobGetHookOwner() uint64   { return ddiastTestOwner.Load() }
func ddiastKnobChangeRuneLength() bool { return ddiastTestRuneLength.Load() != 0 }

func ddiastKnobTripRuneGate(stage uint32) {
	if ddiastTestRuneGate.Load() == stage {
		ddiastHeapGate.CompareAndSwap(1, 3)
	}
}

//go:linkname ddiastTestSetRuneGate github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSetRuneGate
func ddiastTestSetRuneGate(stage uint32) {
	ddiastSetTestKnob(&ddiastTestRuneGate, ddiastKnobRuneGate, stage)
}

//go:linkname ddiastTestSetRuneLength github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSetRuneLength
func ddiastTestSetRuneLength(enabled bool) {
	var value uint32
	if enabled {
		value = 1
	}
	ddiastSetTestKnob(&ddiastTestRuneLength, ddiastKnobRuneLength, value)
}

//go:linkname ddiastTestSetOwner github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSetHookOwner
func ddiastTestSetOwner(owner uint64) {
	ddiastTestOwner.Store(owner)
	if owner == 0 {
		ddiastTestKnobs.And(^ddiastKnobHookOwner)
	} else {
		ddiastTestKnobs.Or(ddiastKnobHookOwner)
	}
}

//go:linkname ddiastTestOnStack github.com/DataDog/dd-iast-go/internal/taint/heapranges.testOnStack
func ddiastTestOnStack(p ddheapunsafe.Pointer) bool {
	gp := getg()
	return uintptr(p) >= gp.stack.lo && uintptr(p) < gp.stack.hi
}

//go:linkname ddiastTestUnsafeContext github.com/DataDog/dd-iast-go/internal/taint/heapranges.testUnsafeContext
func ddiastTestUnsafeContext(s string, a []rune, mode uint32) bool {
	if mode == 1 {
		ok := false
		systemstack(func() { ok = ddiastTestUnsafeLowerings(s, a) })
		return ok
	}
	if mode == 2 {
		mp := getg().m
		return mp.gsignal != nil && !ddiastSafeContext(mp.gsignal)
	}
	if mode == 3 {
		var mu mutex
		lock(&mu)
		ok := ddiastTestUnsafeLowerings(s, a)
		unlock(&mu)
		return ok
	}
	if mode == 4 {
		mp := acquirem()
		old := mp.mallocing
		mp.mallocing = 1
		ok := ddiastTestUnsafeLowerings(s, a)
		mp.mallocing = old
		releasem(mp)
		return ok
	}
	if mode == 5 {
		return ddiastSafeContextValues(true, 0, 0, true, 0) && !ddiastSafeContextValues(true, 0, 1, true, 0)
	}
	return false
}

//go:noinline
func ddiastTestUnsafeLowerings(s string, a []rune) bool {
	var buf tmpBuf
	b := stringtoslicebyte(&buf, s)
	if len(b) != len(s) || ddiastAny(ddheapunsafe.Pointer(ddheapunsafe.SliceData(b)), uintptr(len(b))) {
		return false
	}
	for i := range b {
		if b[i] != s[i] {
			return false
		}
	}
	text := slicebytetostring(&buf, ddheapunsafe.StringData(s), len(s))
	if text != s || ddiastAny(ddheapunsafe.Pointer(ddheapunsafe.StringData(text)), uintptr(len(text))) {
		return false
	}
	parts := [2]string{s, "!"}
	text = concatstrings(&buf, parts[:])
	if len(text) != len(s)+1 || text[len(s)] != '!' || ddiastAny(ddheapunsafe.Pointer(ddheapunsafe.StringData(text)), uintptr(len(text))) {
		return false
	}
	b = concatbytes(&buf, parts[:])
	if len(b) != len(s)+1 || b[len(s)] != '!' || ddiastAny(ddheapunsafe.Pointer(ddheapunsafe.SliceData(b)), uintptr(len(b))) {
		return false
	}
	var runebuf [tmpStringBufSize]rune
	runes := stringtoslicerune(&runebuf, s)
	if len(runes) != len(s) || ddiastAny(ddheapunsafe.Pointer(ddheapunsafe.SliceData(runes)), uintptr(len(runes))*4) {
		return false
	}
	text = slicerunetostring(&buf, a)
	if text != s || ddiastAny(ddheapunsafe.Pointer(ddheapunsafe.StringData(text)), uintptr(len(text))) {
		return false
	}
	var value any = byte(0)
	et := (*eface)(ddheapunsafe.Pointer(&value))._type
	grown := growsliceBuf(ddheapunsafe.Pointer(ddheapunsafe.StringData(s)), len(s)+1, len(s), 1, et, ddheapunsafe.Pointer(&buf[0]), len(buf))
	if grown.len != len(s)+1 || ddiastAny(grown.array, uintptr(len(s))) {
		return false
	}
	for i := range s {
		if *(*byte)(ddheapunsafe.Add(grown.array, i)) != s[i] {
			return false
		}
	}
	return true
}

//go:linkname ddiastTestCleanStackGrow github.com/DataDog/dd-iast-go/internal/taint/heapranges.testCleanStackGrow
//go:noinline
func ddiastTestCleanStackGrow() bool {
	buf := [32]byte{}
	var value any = byte(0)
	et := (*eface)(ddheapunsafe.Pointer(&value))._type
	r := growsliceBuf(nil, 1, 0, 1, et, ddheapunsafe.Pointer(&buf[0]), len(buf))
	return ddiastTestOnStack(r.array)
}

//go:linkname ddiastTestStackConcat github.com/DataDog/dd-iast-go/internal/taint/heapranges.testStackConcat
//go:noinline
func ddiastTestStackConcat() bool {
	buf := [4]byte{'t', 'e', 's', 't'}
	if !ddiastTestOnStack(ddheapunsafe.Pointer(&buf[0])) {
		return false
	}
	s := ddheapunsafe.String((*byte)(noescape(ddheapunsafe.Pointer(&buf[0]))), len(buf))
	r := ddiastHeapConcatstrings([]string{s})
	return !ddiastTestOnStack(ddheapunsafe.Pointer(ddheapunsafe.StringData(r))) && r == "test"
}

//go:linkname ddiastTestHookWord github.com/DataDog/dd-iast-go/internal/taint/heapranges.testHookWord
func ddiastTestHookWord(value uint64, write bool) uint64 {
	gp := getg()
	if write {
		gp.ddiastOwner = value
	}
	return gp.ddiastOwner
}

// ddiastTestGoroutineSize returns the size of the goroutine structure, and the size of the word that this
// module adds to it.
//
//go:linkname ddiastTestGoroutineSize github.com/DataDog/dd-iast-go/internal/taint/heapranges.testGoroutineSize
func ddiastTestGoroutineSize() (uintptr, uintptr) {
	var gp g
	return ddheapunsafe.Sizeof(gp), ddheapunsafe.Sizeof(gp.ddiastOwner)
}

//go:linkname ddiastTestHookCounts github.com/DataDog/dd-iast-go/internal/taint/heapranges.testHookCounts
func ddiastTestHookCounts(enable bool, hook uint32) uint64 {
	if hook == 0 {
		for i := range ddiastHookCounts {
			ddiastHookCounts[i].Store(0)
		}
		if enable {
			ddiastTestKnobs.Or(ddiastKnobHookCounts)
		} else {
			ddiastTestKnobs.And(^ddiastKnobHookCounts)
		}
		return 0
	}
	return ddiastHookCounts[hook-1].Load()
}

//go:linkname ddiastTestHookReady github.com/DataDog/dd-iast-go/internal/taint/heapranges.testHookReady
func ddiastTestHookReady(hook uint64) bool { return ddiastHookReady(hook) }

//go:nosplit
func ddiastCountHook(hook int) {
	knobs := ddiastTestKnobs.Load()
	if knobs&ddiastKnobHookCounts != 0 {
		ddiastKnobCountHook(hook)
	}
}

//go:nosplit
func ddiastKnobCountHook(hook int) { ddiastHookCounts[hook-1].Add(1) }

//go:noinline
//go:nosplit
func ddiastTaintedStrings(a []string) bool {
	if ddiastCountExecuted.Load() != 0 {
		ddiastCountExecution(getg())
	}
	for i := 0; i < len(a); i++ {
		p := ddheapunsafe.Pointer(ddheapunsafe.StringData(a[i]))
		n := uintptr(len(a[i]))
		if ddiastMayHaveTaint(p, n) && ddiastAny(p, n) {
			return true
		}
	}
	return false
}

//go:noinline
//go:nosplit
func ddiastTaintedBytes(p *byte, n int) bool {
	if ddiastCountExecuted.Load() != 0 {
		ddiastCountExecution(getg())
	}
	return n >= 2 && ddiastMayHaveTaint(ddheapunsafe.Pointer(p), uintptr(n)) && ddiastAny(ddheapunsafe.Pointer(p), uintptr(n))
}

//go:noinline
//go:nosplit
func ddiastTaintedString(s string) bool {
	if ddiastCountExecuted.Load() != 0 {
		ddiastCountExecution(getg())
	}
	return ddiastStringHasTaint(s)
}

// ddiastStringHasTaint is ddiastTaintedString for the callers that are not a guard: it does not count.
//
//go:noinline
//go:nosplit
func ddiastStringHasTaint(s string) bool {
	p, n := ddheapunsafe.Pointer(ddheapunsafe.StringData(s)), uintptr(len(s))
	return ddiastMayHaveTaint(p, n) && ddiastAny(p, n)
}

//go:noinline
//go:nosplit
func ddiastTaintedRunes(a []rune) bool {
	if ddiastCountExecuted.Load() != 0 {
		ddiastCountExecution(getg())
	}
	if len(a) == 0 {
		return false
	}
	p, n := ddheapunsafe.Pointer(ddheapunsafe.SliceData(a)), uintptr(len(a))*4
	return ddiastMayHaveTaint(p, n) && ddiastAny(p, n)
}

//go:noinline
//go:nosplit
func ddiastTaintedGrow(p ddheapunsafe.Pointer, newLen, num int, et *_type) bool {
	if ddiastCountExecuted.Load() != 0 {
		ddiastCountExecution(getg())
	}
	if et.Pointers() || et.Size_ == 0 || p == nil || newLen < 0 || newLen <= num {
		return false
	}
	n, overflow := ddheapmath.MulUintptr(uintptr(newLen-num), et.Size_)
	return !overflow && ddiastMayHaveTaint(p, n) && ddiastAny(p, n)
}

//go:noinline
func ddiastHeapCopy(dst, src ddheapunsafe.Pointer, n uintptr, kind uint8) {
	ddiastCountHook(8)
	var work ddiastCopyWork
	ddiastCopy(dst, src, n, kind, ddiastHookOwner(), ddheapunsafe.Pointer(&work))
	KeepAlive(dst)
	KeepAlive(src)
}

//go:noinline
func ddiastHeapCopyStrings(dst ddheapunsafe.Pointer, a []string, kind uint8) {
	var offset uintptr
	for _, s := range a {
		n := uintptr(len(s))
		src := ddheapunsafe.Pointer(ddheapunsafe.StringData(s))
		part := ddheapunsafe.Add(dst, offset)
		if part != src && ddiastStringHasTaint(s) {
			ddiastHeapCopy(part, src, n, kind)
		}
		offset += n
	}
}

//go:noinline
func ddiastHeapConcatstrings(a []string) string {
	ddiastCountHook(1)
	gp := getg()
	gp.ddiastOwner = gp.ddiastOwner&^ddiastTokenMask | 1<<ddiastTokenShift
	r := concatstrings(nil, a)
	ddiastHeapCopyStrings(ddheapunsafe.Pointer(ddheapunsafe.StringData(r)), a, 0)
	return *(*string)(noescape(ddheapunsafe.Pointer(&r)))
}

//go:noinline
func ddiastHeapConcatbytes(a []string) []byte {
	ddiastCountHook(2)
	gp := getg()
	gp.ddiastOwner = gp.ddiastOwner&^ddiastTokenMask | 2<<ddiastTokenShift
	r := concatbytes(nil, a)
	ddiastHeapCopyStrings(ddheapunsafe.Pointer(ddheapunsafe.SliceData(r)), a, 2)
	return *(*[]byte)(noescape(ddheapunsafe.Pointer(&r)))
}

//go:noinline
func ddiastHeapSlicebytetostring(ptr *byte, n int) string {
	ddiastCountHook(3)
	gp := getg()
	gp.ddiastOwner = gp.ddiastOwner&^ddiastTokenMask | 3<<ddiastTokenShift
	r := slicebytetostring(nil, ptr, n)
	ddiastHeapCopy(ddheapunsafe.Pointer(ddheapunsafe.StringData(r)), ddheapunsafe.Pointer(ptr), uintptr(n), 0)
	return *(*string)(noescape(ddheapunsafe.Pointer(&r)))
}

//go:noinline
func ddiastHeapStringtoslicebyte(s string) []byte {
	ddiastCountHook(4)
	gp := getg()
	gp.ddiastOwner = gp.ddiastOwner&^ddiastTokenMask | 4<<ddiastTokenShift
	r := stringtoslicebyte(nil, s)
	ddiastHeapCopy(ddheapunsafe.Pointer(ddheapunsafe.SliceData(r)), ddheapunsafe.Pointer(ddheapunsafe.StringData(s)), uintptr(len(s)), 2)
	return *(*[]byte)(noescape(ddheapunsafe.Pointer(&r)))
}

//go:noinline
func ddiastHeapStringtoslicerune(s string) []rune {
	ddiastCountHook(5)
	gp := getg()
	gp.ddiastOwner = gp.ddiastOwner&^ddiastTokenMask | 5<<ddiastTokenShift
	r := stringtoslicerune(nil, s)
	ddiastMapRunes(ddheapunsafe.Pointer(ddheapunsafe.SliceData(r)), uintptr(len(r))*4, ddheapunsafe.Pointer(ddheapunsafe.StringData(s)), uintptr(len(s)), s, nil, true)
	return *(*[]rune)(noescape(ddheapunsafe.Pointer(&r)))
}

//go:noinline
func ddiastHeapSlicerunetostring(a []rune) string {
	ddiastCountHook(6)
	gp := getg()
	gp.ddiastOwner = gp.ddiastOwner&^ddiastTokenMask | 6<<ddiastTokenShift
	r := slicerunetostring(nil, a)
	ddiastMapRunes(ddheapunsafe.Pointer(ddheapunsafe.StringData(r)), uintptr(len(r)), ddheapunsafe.Pointer(ddheapunsafe.SliceData(a)), uintptr(len(a))*4, "", a, false)
	return *(*string)(noescape(ddheapunsafe.Pointer(&r)))
}

// ddiastHeapGrowslice does not use the caller's stack buffer. Tainted growth
// allocates on the heap, so its capacity can differ from an unwoven build.
//
//go:noinline
func ddiastHeapGrowslice(p ddheapunsafe.Pointer, newLen, oldCap, num int, et *_type) slice {
	ddiastCountHook(7)
	gp := getg()
	gp.ddiastOwner = gp.ddiastOwner&^ddiastTokenMask | 7<<ddiastTokenShift
	r := growslice(p, newLen, oldCap, num, et)
	ddiastHeapCopy(r.array, p, uintptr(newLen-num)*et.Size_, 2)
	return *(*slice)(noescape(ddheapunsafe.Pointer(&r)))
}

type ddiastRuneWork struct {
	mapWork  ddiastMapWork
	segments [131]ddiastMapSegment
}

//go:noinline
func ddiastMapRunes(dst ddheapunsafe.Pointer, dstLen uintptr, src ddheapunsafe.Pointer, srcLen uintptr, s string, a []rune, decode bool) {
	if dstLen == 0 || dstLen > uintptr(^uint32(0)) || srcLen > uintptr(^uint32(0)) {
		return
	}
	knobs := ddiastTestKnobs.Load()
	if knobs&ddiastKnobRuneGate != 0 {
		ddiastKnobTripRuneGate(1)
	}
	if ddiastHeapGate.Load() != 1 {
		return
	}
	span, offset, index := ddiastClassify(dst, dstLen)
	if span == nil {
		return
	}
	var work ddiastRuneWork
	var inputs [1]ddiastMapInput
	inputs[0] = ddiastMapInput{p: src, n: srcLen}
	var sources [4]ddiastMapSource
	mp, processor := ddiastEnterWriter(knobs)
	if mp == nil {
		ddiastPoisonNoProcessor(span, index, knobs)
		return
	}
	ddiastMapInputs(inputs[:], &sources, (*ddiastMapWork)(noescape(ddheapunsafe.Pointer(&work.mapWork))))
	ddiastLeave(mp, processor)
	segments := ddiastRuneSegments(&work.segments, &sources[0], dstLen, srcLen, s, a, decode)
	if knobs&ddiastKnobRuneGate != 0 {
		ddiastKnobTripRuneGate(2)
	}
	if ddiastHeapGate.Load() != 1 {
		return
	}
	mp, processor = ddiastEnterWriter(knobs)
	if mp == nil {
		ddiastPoisonNoProcessor(span, index, knobs)
		return
	}
	kind := uint8(0)
	if decode {
		kind = 2
	}
	ddiastMapPublish(dst, dstLen, inputs[:], segments, kind, ddiastHookOwner(), &work.mapWork, &sources, span, offset, index, knobs, processor)
	ddiastLeave(mp, processor)
	KeepAlive(src)
	KeepAlive(dst)
}

func ddiastUTF8Width(s string) uintptr {
	for i := range s {
		if i != 0 {
			return uintptr(i)
		}
	}
	return uintptr(len(s))
}

func ddiastRuneSegments(out *[131]ddiastMapSegment, source *ddiastMapSource, dstLen, srcLen uintptr, s string, a []rune, decode bool) []ddiastMapSegment {
	fallback := func(flags uint8) []ddiastMapSegment {
		out[0] = ddiastMapSegment{dstLen: uint32(dstLen), srcLen: uint32(srcLen), flags: flags}
		return out[:1]
	}
	if source.bad {
		return fallback(0)
	}
	var srcPos, dstPos uintptr
	var cursor, count uint32
	var previous uint64
	var started bool
	var temp [4]byte
	knobs := ddiastTestKnobs.Load()
	changeLength := false
	if !decode && knobs&ddiastKnobRuneLength != 0 {
		changeLength = ddiastKnobChangeRuneLength()
	}
	for srcPos < srcLen {
		if srcLen > uintptr(ddiastSnapshotSize) && srcPos >= uintptr(ddiastSnapshotSize)-4 {
			if count == uint32(len(out)) || dstPos >= dstLen {
				return fallback(2 | 4)
			}
			out[count] = ddiastMapSegment{dstOff: uint32(dstPos), dstLen: uint32(dstLen - dstPos), srcOff: uint32(srcPos), srcLen: uint32(srcLen - srcPos), flags: 2 | 4}
			return out[:count+1]
		}
		var srcNext, dstNext uintptr
		if decode {
			srcNext = srcPos + 1
			if s[srcPos] >= 0x80 {
				srcNext = srcPos + ddiastUTF8Width(s[srcPos:])
			}
			dstNext = dstPos + 4
		} else {
			srcNext = srcPos + 4
			dstNext = dstPos + uintptr(encoderune(temp[:], a[srcPos/4]))
			if changeLength {
				dstNext++
				changeLength = false
			}
		}
		if srcNext > srcLen || dstNext > dstLen {
			return fallback(2 | 4)
		}
		lo, hi := uint64(source.offset)+uint64(srcPos), uint64(source.offset)+uint64(srcNext)
		for cursor < source.count && uint64(source.items[cursor].offset)+uint64(source.items[cursor].length) <= lo {
			cursor++
		}
		var mask uint64
		for i := cursor; i < source.count && uint64(source.items[i].offset) < hi; i++ {
			mask |= uint64(1) << i
		}
		if !started || mask != previous {
			if count == uint32(len(out)) {
				return fallback(2 | 4)
			}
			out[count] = ddiastMapSegment{dstOff: uint32(dstPos), srcOff: uint32(srcPos)}
			count++
			previous, started = mask, true
		}
		seg := &out[count-1]
		seg.srcLen = uint32(srcNext) - seg.srcOff
		seg.dstLen = uint32(dstNext) - seg.dstOff
		srcPos, dstPos = srcNext, dstNext
	}
	if dstPos != dstLen || count == 0 {
		return fallback(2 | 4)
	}
	return out[:count]
}

var (
	ddiastHeapGate   ddheapatomic.Uint32
	ddiastGateLive   ddheapatomic.Uint32
	ddiastProbeStart ddheapatomic.Uintptr
	ddiastProbeEnd   ddheapatomic.Uintptr
	_                *sysMemStat                              = &memstats.other_sys
	_                *ddheapatomic.Uint64                     = &gcController.mappedReady
	_                func(*sysMemStat, int64)                 = (*sysMemStat).add
	_                func(*ddheapatomic.Uint64, int64) uint64 = (*ddheapatomic.Uint64).Add
	_                func(uintptr) *mspan                     = spanOfHeap
	_                func(*mspan, uintptr) uintptr            = (*mspan).objIndex
	_                func(*mspan) uintptr                     = (*mspan).base
	_                func() *g                                = getg
	_                *bool                                    = &arm64HasATOMICS
)

var (
	_ func(*tmpBuf, []string) string                                                     = concatstrings
	_ func(*tmpBuf, []string) []byte                                                     = concatbytes
	_ func(*tmpBuf, *byte, int) string                                                   = slicebytetostring
	_ func(*tmpBuf, string) []byte                                                       = stringtoslicebyte
	_ func(*[tmpStringBufSize]rune, string) []rune                                       = stringtoslicerune
	_ func(*tmpBuf, []rune) string                                                       = slicerunetostring
	_ func(ddheapunsafe.Pointer, int, int, int, *_type) slice                            = growslice
	_ func(ddheapunsafe.Pointer, int, int, int, *_type, ddheapunsafe.Pointer, int) slice = growsliceBuf
	_ func(ddheapunsafe.Pointer) ddheapunsafe.Pointer                                    = noescape
	_ func() *m                                                                          = acquirem
	_ func(*m)                                                                           = releasem
	_ func(puintptr) *p                                                                  = puintptr.ptr
	_ func(any)                                                                          = KeepAlive
	_ func() int64                                                                       = nanotime
	_ func(uint32)                                                                       = procyield
	_ func()                                                                             = osyield
	_ func(uintptr) *mspan                                                               = spanOf
	_ func(uint32) stack                                                                 = stackalloc
	_ func(stack)                                                                        = stackfree
	_ func(func())                                                                       = systemstack
	_ func(ddheapunsafe.Pointer, uintptr, bool) bool                                     = freegc
	_ func(*mSpanStateBox) mSpanState                                                    = (*mSpanStateBox).get
	_ mSpanState                                                                         = mSpanInUse
	_ mSpanState                                                                         = mSpanManual
	_ uintptr                                                                            = pageSize
	_ func(*mspan) *gcBits                                                               = func(s *mspan) *gcBits { return s.gcmarkBits }
	_ func(*mspan) int                                                                   = (*mspan).countAlloc
	_ func(*mspan, uintptr) bool                                                         = (*mspan).isFree
	_ func(*mcache, spanClass, uintptr)                                                  = (*mcache).addReusableNoscan
	_ string                                                                             = GOOS
	_ bool                                                                               = runtimeFreegcEnabled
	_ bool                                                                               = asanenabled
	_ bool                                                                               = msanenabled
	_ [ddheapgc.MaxObjsPerSpan - 1024]byte
	_ [1024 - ddheapgc.MaxObjsPerSpan]byte
)

var (
	_ func(uintptr, uintptr) (uintptr, bool) = ddheapmath.MulUintptr
	_ *mutex
	_ *eface
	_ func(*mutex)           = lock
	_ func(*mutex)           = unlock
	_ func([]byte, rune) int = encoderune
)

const (
	ddiastKnobSetFailures = uint32(1 << iota)
	ddiastKnobClearFailures
	ddiastKnobCopyFailures
	ddiastKnobMapFailures
	ddiastKnobPauseReader
	ddiastKnobSkipAnnounce
	ddiastKnobPausePublish
	ddiastKnobPausePop
	ddiastKnobPauseBatch
	ddiastKnobHooksOff
	ddiastKnobWatchReusable
	ddiastKnobNoSnapshots
	ddiastKnobRangeLimit
	ddiastKnobPauseRetire
	ddiastKnobPauseSlab
	ddiastKnobHookOwner
	ddiastKnobRuneLength
	ddiastKnobHookCounts
	ddiastKnobRuneGate
	ddiastKnobMarkFailures
	ddiastKnobWriteNoEntry
)

var (
	ddiastTestKnobs      ddheapatomic.Uint32
	ddiastTestOwner      ddheapatomic.Uint64
	ddiastTestRuneLength ddheapatomic.Uint32
	ddiastTestRuneGate   ddheapatomic.Uint32
	ddiastHookCounts     [8]ddheapatomic.Uint64
	ddiastRangeLimit     ddheapatomic.Uint32
	ddiastSnapshotsOff   ddheapatomic.Uint32
	ddiastClearFailures  ddheapatomic.Uint32
	ddiastSetFailures    ddheapatomic.Uint32
	ddiastCopyFailures   ddheapatomic.Uint32
	ddiastMapFailures    ddheapatomic.Uint32
	ddiastMarkFailures   ddheapatomic.Uint32
	ddiastWriteNoEntry   ddheapatomic.Uint32
	ddiastClearHooksOff  ddheapatomic.Uint32
	ddiastWatchM         ddheapatomic.Uint64
	ddiastWatchCount     uint32
	ddiastWatchPointers  [256]uintptr
	ddiastPauseReader    ddheapatomic.Uint32
	ddiastReaderPaused   ddheapatomic.Uint32
	ddiastSkipAnnounce   ddheapatomic.Uint32
	ddiastPausePublish   ddheapatomic.Uint32
	ddiastPublishPaused  ddheapatomic.Uint32
	ddiastPauseBatch     ddheapatomic.Uint32
	ddiastBatchPaused    ddheapatomic.Uint32
	ddiastHoldStarted    ddheapatomic.Uint32
	ddiastHoldRelease    ddheapatomic.Uint32
	ddiastPausePop       ddheapatomic.Uint32
	ddiastPopPaused      ddheapatomic.Uint32
	ddiastPauseTimeout   ddheapatomic.Uint32
	ddiastPauseRetire    ddheapatomic.Uint64
	ddiastRetirePaused   ddheapatomic.Uint32
	ddiastRetireRelease  ddheapatomic.Uint32
	ddiastPauseSlab      ddheapatomic.Uint64
	ddiastSlabPaused     ddheapatomic.Uint32
	ddiastSlabRelease    ddheapatomic.Uint32
)

//go:linkname ddiastGoroutineOwner github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenGoroutineOwner
//go:nosplit
func ddiastGoroutineOwner() uint64 { return getg().ddiastOwner & (1<<46 - 1) }

//go:linkname ddiastSetGoroutineOwner github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetGoroutineOwner
//go:nosplit
func ddiastSetGoroutineOwner(owner uint64) {
	gp := getg()
	gp.ddiastOwner = gp.ddiastOwner&^(1<<46-1) | owner&(1<<46-1)
}

//go:linkname ddiastSetGoroutineToken github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetGoroutineToken
//go:nosplit
func ddiastSetGoroutineToken(token uint8) {
	gp := getg()
	gp.ddiastOwner = gp.ddiastOwner&(1<<56-1) | uint64(token)<<56
}

//go:linkname ddiastTakeGoroutineToken github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenTakeGoroutineToken
//go:nosplit
func ddiastTakeGoroutineToken(token uint8) bool {
	gp := getg()
	if uint8(gp.ddiastOwner>>56) != token {
		return false
	}
	gp.ddiastOwner &= 1<<56 - 1
	return true
}

// Bit 46 of the owner word of a goroutine: the next read of a request body on this goroutine writes into an
// array that a decoder allocated for itself.
const ddiastPrivateReadBit = uint64(1) << 46

//go:linkname ddiastSetGoroutinePrivateRead github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetGoroutinePrivateRead
//go:nosplit
func ddiastSetGoroutinePrivateRead() {
	gp := getg()
	gp.ddiastOwner |= ddiastPrivateReadBit
}

//go:linkname ddiastTakeGoroutinePrivateRead github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenTakeGoroutinePrivateRead
//go:nosplit
func ddiastTakeGoroutinePrivateRead() bool {
	gp := getg()
	if gp.ddiastOwner&ddiastPrivateReadBit == 0 {
		return false
	}
	gp.ddiastOwner &^= ddiastPrivateReadBit
	return true
}

// Bit 47 of the owner word of a goroutine: this goroutine holds the decoder record of its request owner.
const ddiastDecoderBit = uint64(1) << 47

//go:linkname ddiastSetGoroutineDecoderMark github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetGoroutineDecoderMark
//go:nosplit
func ddiastSetGoroutineDecoderMark(held bool) {
	gp := getg()
	if held {
		gp.ddiastOwner |= ddiastDecoderBit
	} else {
		gp.ddiastOwner &^= ddiastDecoderBit
	}
}

//go:linkname ddiastGoroutineDecoderMark github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenGoroutineDecoderMark
//go:nosplit
func ddiastGoroutineDecoderMark() bool { return getg().ddiastOwner&ddiastDecoderBit != 0 }

//go:linkname ddiastHeapRangesNeedRuntime runtime.ddiastHeapRangesNeedTheWovenRuntime
func ddiastHeapRangesNeedRuntime() {}

var ddiastReadAllReady ddheapatomic.Uint32

// ddiastReadAllIsReady is the guard of the woven io.ReadAll. The flag is in the runtime because an import
// of an atomic package cannot be added to io.
//
//go:linkname ddiastReadAllIsReady
//go:nosplit
func ddiastReadAllIsReady() bool { return ddiastReadAllReady.Load() != 0 }

//go:linkname ddiastSetReadAllReady github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetReadAllReady
func ddiastSetReadAllReady(ready bool) {
	if ready {
		ddiastReadAllReady.Store(1)
	} else {
		ddiastReadAllReady.Store(0)
	}
}

var ddiastFmtReady ddheapatomic.Uint32

// ddiastFmtIsReady is the guard of the woven fmt hooks. The flag is in the runtime for the same reason as the
// io.ReadAll flag.
//
//go:linkname ddiastFmtIsReady
//go:nosplit
func ddiastFmtIsReady() bool { return ddiastFmtReady.Load() != 0 }

//go:linkname ddiastSetFmtReady github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetFmtReady
func ddiastSetFmtReady(ready bool) {
	if ready {
		ddiastFmtReady.Store(1)
	} else {
		ddiastFmtReady.Store(0)
	}
}

var ddiastStringsReady ddheapatomic.Uint32

// ddiastStringsIsReady is the guard of the woven strings hooks. The flag is in the runtime for the same reason
// as the io.ReadAll flag.
//
//go:linkname ddiastStringsIsReady
//go:nosplit
func ddiastStringsIsReady() bool { return ddiastStringsReady.Load() != 0 }

//go:linkname ddiastSetStringsReady github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetStringsReady
func ddiastSetStringsReady(ready bool) {
	if ready {
		ddiastStringsReady.Store(1)
	} else {
		ddiastStringsReady.Store(0)
	}
}

var ddiastBytesReady ddheapatomic.Uint32

// ddiastBytesIsReady is the guard of the woven bytes hooks. The flag is in the runtime for the same reason as
// the io.ReadAll flag.
//
//go:linkname ddiastBytesIsReady
//go:nosplit
func ddiastBytesIsReady() bool { return ddiastBytesReady.Load() != 0 }

//go:linkname ddiastSetBytesReady github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetBytesReady
func ddiastSetBytesReady(ready bool) {
	if ready {
		ddiastBytesReady.Store(1)
	} else {
		ddiastBytesReady.Store(0)
	}
}

var ddiastStrconvReady ddheapatomic.Uint32

// ddiastStrconvIsReady is the guard of the woven strconv hooks. The flag is in the runtime for the same reason as
// the io.ReadAll flag.
//
//go:linkname ddiastStrconvIsReady
//go:nosplit
func ddiastStrconvIsReady() bool { return ddiastStrconvReady.Load() != 0 }

//go:linkname ddiastSetStrconvReady github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetStrconvReady
func ddiastSetStrconvReady(ready bool) {
	if ready {
		ddiastStrconvReady.Store(1)
	} else {
		ddiastStrconvReady.Store(0)
	}
}

var ddiastURLReady ddheapatomic.Uint32

// ddiastURLIsReady is the guard of the woven net/url hooks. The flag is in the runtime for the same reason as the
// io.ReadAll flag.
//
//go:linkname ddiastURLIsReady
//go:nosplit
func ddiastURLIsReady() bool { return ddiastURLReady.Load() != 0 }

//go:linkname ddiastSetURLReady github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetURLReady
func ddiastSetURLReady(ready bool) {
	if ready {
		ddiastURLReady.Store(1)
	} else {
		ddiastURLReady.Store(0)
	}
}

var ddiastReaderReady ddheapatomic.Uint32

// ddiastReaderIsReady is the guard of the woven hooks of the bufio, bytes and strings readers. The flag is in
// the runtime for the same reason as the io.ReadAll flag.
//
//go:linkname ddiastReaderIsReady
//go:nosplit
func ddiastReaderIsReady() bool { return ddiastReaderReady.Load() != 0 }

//go:linkname ddiastSetReaderReady github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetReaderReady
func ddiastSetReaderReady(ready bool) {
	if ready {
		ddiastReaderReady.Store(1)
	} else {
		ddiastReaderReady.Store(0)
	}
}

var ddiastJSONReady ddheapatomic.Uint32

// ddiastJSONIsReady is the guard of the woven encoding/json hooks. The flag is in the runtime for the same
// reason as the io.ReadAll flag.
//
//go:linkname ddiastJSONIsReady
//go:nosplit
func ddiastJSONIsReady() bool { return ddiastJSONReady.Load() != 0 }

//go:linkname ddiastSetJSONReady github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetJSONReady
func ddiastSetJSONReady(ready bool) {
	if ready {
		ddiastJSONReady.Store(1)
	} else {
		ddiastJSONReady.Store(0)
	}
}

var ddiastJSONV2Ready ddheapatomic.Uint32

// ddiastJSONV2IsReady is the guard of the woven hooks of the second implementation of encoding/json. The flag
// is in the runtime for the same reason as the io.ReadAll flag.
//
//go:linkname ddiastJSONV2IsReady
//go:nosplit
func ddiastJSONV2IsReady() bool { return ddiastJSONV2Ready.Load() != 0 }

//go:linkname ddiastSetJSONV2Ready github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSetJSONV2Ready
func ddiastSetJSONV2Ready(ready bool) {
	if ready {
		ddiastJSONV2Ready.Store(1)
	} else {
		ddiastJSONV2Ready.Store(0)
	}
}

//go:linkname ddiastHeapRangesGate github.com/DataDog/dd-iast-go/internal/taint/heapranges.runtimeGate
func ddiastHeapRangesGate() uint32 {
	return ddiastHeapGate.Load()
}

//go:linkname ddiastGateCompareAndSwap github.com/DataDog/dd-iast-go/internal/taint/heapranges.gateCompareAndSwap
func ddiastGateCompareAndSwap(old, next uint32) bool {
	if !ddiastHeapGate.CompareAndSwap(old, next) {
		return false
	}
	if old == 0 && next == 1 {
		ddiastGateLive.Add(1)
	}
	return true
}

//go:linkname ddiastGateLiveCount github.com/DataDog/dd-iast-go/internal/taint/heapranges.gateLiveCount
func ddiastGateLiveCount() uint32 { return ddiastGateLive.Load() }

//go:linkname ddiastArm64HasAtomics github.com/DataDog/dd-iast-go/internal/taint/heapranges.arm64HasAtomics
func ddiastArm64HasAtomics() bool { return arm64HasATOMICS }

var ddiastRuntimeTrip ddheapatomic.Uint32

//go:nosplit
func ddiastTripInvariant() {
	ddiastRuntimeTrip.Store(1)
	if !ddiastHeapGate.CompareAndSwap(0, 3) {
		ddiastHeapGate.CompareAndSwap(1, 3)
	}
}

//go:linkname ddiastRuntimeTripPending github.com/DataDog/dd-iast-go/internal/taint/heapranges.tripPending
func ddiastRuntimeTripPending() bool { return ddiastRuntimeTrip.Load() != 0 }

//go:linkname ddiastPlatformSupported github.com/DataDog/dd-iast-go/internal/taint/heapranges.platformSupported
func ddiastPlatformSupported() bool { return !asanenabled && !msanenabled }

var ddiastAccountedBytes ddheapatomic.Uint64

//go:linkname ddiastHeapRangesAccountSlab github.com/DataDog/dd-iast-go/internal/taint/heapranges.accountSlab
//go:nosplit
func ddiastHeapRangesAccountSlab() {
	memstats.other_sys.add(1 << 20)
	gcController.mappedReady.Add(1 << 20)
	ddiastAccountedBytes.Add(1 << 20)
}

//go:linkname ddiastTestAccountedBytes github.com/DataDog/dd-iast-go/internal/taint/heapranges.testAccountedBytes
func ddiastTestAccountedBytes() uint64 { return ddiastAccountedBytes.Load() }

var (
	ddiastEpoch         ddheapatomic.Uint64
	ddiastAnnouncements [1024]ddheapatomic.Uint64
)

//go:linkname ddiastInitEpoch github.com/DataDog/dd-iast-go/internal/taint/heapranges.initEpoch
func ddiastInitEpoch() { ddiastEpoch.CompareAndSwap(0, 1) }

//go:nosplit
func ddiastEnter() (*m, uint32) {
	mp := acquirem()
	processor := mp.p.ptr()
	if processor == nil || uint32(processor.id) >= uint32(len(ddiastAnnouncements)) {
		releasem(mp)
		return nil, 0
	}
	epoch := ddiastEpoch.Load()
	if epoch == 0 {
		releasem(mp)
		return nil, 0
	}
	index := uint32(processor.id)
	ddiastAnnouncements[index].Store(epoch)
	return mp, index
}

//go:nosplit
func ddiastLeave(mp *m, index uint32) {
	ddiastAnnouncements[index].Store(0)
	releasem(mp)
}

// ddiastEnterWriter is ddiastEnter for the write paths. A test can make it
// report no processor. The read paths do not load the knob word, so they call
// ddiastEnter.
//
//go:nosplit
func ddiastEnterWriter(knobs uint32) (*m, uint32) {
	mp, processor := ddiastEnter()
	if mp != nil && knobs&ddiastKnobWriteNoEntry != 0 {
		ddiastLeave(mp, processor)
		mp = nil
	}
	return mp, processor
}

//go:linkname ddiastTestEpoch github.com/DataDog/dd-iast-go/internal/taint/heapranges.testEpoch
func ddiastTestEpoch() bool {
	mp, index := ddiastEnter()
	if mp == nil {
		return false
	}
	epoch := ddiastEpoch.Load()
	ok := epoch != 0 && ddiastAnnouncements[index].Load() == epoch
	ddiastLeave(mp, index)
	return ok && ddiastAnnouncements[index].Load() == 0
}

type ddiastOutputRange struct {
	offset uint32
	length uint32
	origin uint64
	marks  uint8
	flags  uint8
	_      [6]byte
}

var (
	_ [24 - ddheapunsafe.Sizeof(ddiastOutputRange{})]byte
	_ [ddheapunsafe.Sizeof(ddiastOutputRange{}) - 24]byte
	_ [0 - ddheapunsafe.Offsetof(ddiastOutputRange{}.offset)]byte
	_ [ddheapunsafe.Offsetof(ddiastOutputRange{}.offset) - 0]byte
	_ [4 - ddheapunsafe.Offsetof(ddiastOutputRange{}.length)]byte
	_ [ddheapunsafe.Offsetof(ddiastOutputRange{}.length) - 4]byte
	_ [8 - ddheapunsafe.Offsetof(ddiastOutputRange{}.origin)]byte
	_ [ddheapunsafe.Offsetof(ddiastOutputRange{}.origin) - 8]byte
	_ [16 - ddheapunsafe.Offsetof(ddiastOutputRange{}.marks)]byte
	_ [ddheapunsafe.Offsetof(ddiastOutputRange{}.marks) - 16]byte
	_ [17 - ddheapunsafe.Offsetof(ddiastOutputRange{}.flags)]byte
	_ [ddheapunsafe.Offsetof(ddiastOutputRange{}.flags) - 17]byte
)

type ddiastRange struct {
	offset   uint32
	length   uint32
	origin   uint64
	snapshot uint32
	marks    uint8
	flags    uint8
	_        [2]byte
}

type ddiastRecord struct {
	next    ddheapatomic.Uint32
	count   uint8
	kind    uint8
	records uint8
	_       [25]byte
	ranges  [4]ddiastRange
}

type ddiastTable struct {
	base    ddheapatomic.Uint64
	_       [56]byte
	entries [1024]ddheapatomic.Uint32
}

const (
	ddiastSpanPoison      = uint64(1)
	ddiastSpanInline      = uint64(2)
	ddiastSpanTagMask     = uint64(63)
	ddiastEntryPoison     = ^uint32(0)
	ddiastEntryPrivate    = ^uint32(1)
	ddiastFlagConflict    = uint8(1)
	ddiastFlagExposedPath = uint8(2)
)

//go:nosplit
func ddiastReadEntry(span *mspan, index uint32) uint32 {
	state := span.ddiastTaint.Load()
	if state == 0 {
		return 0
	}
	return ddiastReadEntryState(state, span.base(), uint32(span.nelems), index)
}

//go:nosplit
func ddiastReadEntryState(state uint64, base uintptr, count, index uint32) uint32 {
	if index >= count || index >= 1024 {
		return 0
	}
	if state == 0 {
		return 0
	}
	if state == ddiastSpanPoison {
		return ddiastEntryPoison
	}
	if state&ddiastSpanTagMask == ddiastSpanInline {
		if count != 1 || index != 0 {
			return 0
		}
		return uint32(state >> 32)
	}
	if state&ddiastSpanTagMask != 0 {
		return 0
	}
	table := (*ddiastTable)(ddheapunsafe.Pointer(uintptr(state)))
	if table.base.Load() != uint64(base) {
		return 0
	}
	return table.entries[index].Load()
}

//go:nosplit
func ddiastBindTable(table *ddiastTable, base uintptr) bool {
	if base == 0 {
		return false
	}
	value := table.base.Load()
	if value == uint64(base) {
		return true
	}
	if value != 0 {
		return false
	}
	return table.base.CompareAndSwap(0, uint64(base)) || table.base.Load() == uint64(base)
}

var (
	ddiastTablesCreated  ddheapatomic.Uint64
	ddiastTableUnitsLost ddheapatomic.Uint64
)

//go:nosplit
func ddiastTableForSpan(span *mspan, create bool) *ddiastTable {
	state := span.ddiastTaint.Load()
	if state == 0 && create {
		entry := ddiastAllocateUnits(65)
		if entry == 0 {
			return nil
		}
		address := ddiastSlabAddress(entry)
		if address == 0 {
			return nil
		}
		table := (*ddiastTable)(ddheapunsafe.Pointer(address))
		table.base.Store(uint64(span.base()))
		if span.ddiastTaint.CompareAndSwap(0, uint64(address)) {
			ddiastTablesCreated.Add(1)
			return table
		}
		ddiastTableUnitsLost.Add(65)
		state = span.ddiastTaint.Load()
	}
	if state == 0 || state&ddiastSpanTagMask != 0 {
		return nil
	}
	table := (*ddiastTable)(ddheapunsafe.Pointer(uintptr(state)))
	if !ddiastBindTable(table, span.base()) {
		return nil
	}
	return table
}

//go:nosplit
func ddiastCompareEntry(span *mspan, index, old, next uint32) bool {
	if index >= uint32(span.nelems) || index >= 1024 {
		return false
	}
	state := span.ddiastTaint.Load()
	if span.nelems == 1 && (state == 0 || state&ddiastSpanTagMask == ddiastSpanInline) {
		if index != 0 {
			return false
		}
		expected := uint64(0)
		if old != 0 {
			expected = uint64(old)<<32 | ddiastSpanInline
		}
		replacement := uint64(0)
		if next != 0 {
			replacement = uint64(next)<<32 | ddiastSpanInline
		}
		return span.ddiastTaint.CompareAndSwap(expected, replacement)
	}
	if state == 0 && old == 0 && next == 0 {
		return span.ddiastTaint.CompareAndSwap(0, 0)
	}
	table := ddiastTableForSpan(span, state == 0 && old == 0 && next != 0)
	return table != nil && table.entries[index].CompareAndSwap(old, next)
}

//go:nosplit
func ddiastPublishEntry(span *mspan, index, old, next, processor, knobs uint32) bool {
	if knobs&ddiastKnobPausePublish != 0 {
		ddiastKnobWaitPublish()
	}
	if old == ddiastEntryPoison || next == ddiastEntryPoison || !ddiastCompareEntry(span, index, old, next) {
		return false
	}
	if old != next && ddiastRecordEntry(old) {
		ddiastRetireWriter(processor, old, ddiastRetireRecord, knobs)
	}
	return true
}

//go:linkname ddiastTestPublishEntry github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPublishEntry
func ddiastTestPublishEntry(p ddheapunsafe.Pointer, old, next uint32) bool {
	span, _, index := ddiastClassify(p, 1)
	if span == nil {
		return false
	}
	mp, processor := ddiastEnter()
	if mp == nil {
		return false
	}
	ok := ddiastPublishEntry(span, index, old, next, processor, ddiastTestKnobs.Load())
	ddiastLeave(mp, processor)
	KeepAlive(p)
	return ok
}

//go:linkname ddiastTestRetireOwn github.com/DataDog/dd-iast-go/internal/taint/heapranges.testRetireOwn
func ddiastTestRetireOwn(entry uint32) bool {
	knobs := ddiastTestKnobs.Load()
	mp, processor := ddiastEnter()
	if mp == nil {
		return ddiastRetireWriter(ddiastSlabCount, entry, ddiastRetireRecord, knobs)
	}
	ok := ddiastRetireWriter(processor, entry, ddiastRetireRecord, knobs)
	ddiastLeave(mp, processor)
	return ok
}

//go:nosplit
func ddiastPoisonEntry(span *mspan, index uint32) (uint32, bool) {
	if index >= uint32(span.nelems) || index >= 1024 {
		return 0, false
	}
	state := span.ddiastTaint.Load()
	if state == ddiastSpanPoison {
		return 0, true
	}
	if span.nelems == 1 && (state == 0 || state&ddiastSpanTagMask == ddiastSpanInline) {
		old := span.ddiastTaint.Swap(uint64(ddiastEntryPoison)<<32 | ddiastSpanInline)
		if old == 0 {
			return 0, true
		}
		return uint32(old >> 32), true
	}
	if state == 0 {
		if span.ddiastTaint.CompareAndSwap(0, ddiastSpanPoison) {
			return 0, true
		}
		state = span.ddiastTaint.Load()
	}
	if state == ddiastSpanPoison {
		return 0, true
	}
	if state == 0 || state&ddiastSpanTagMask != 0 {
		ddiastTripInvariant()
		return 0, false
	}
	table := (*ddiastTable)(ddheapunsafe.Pointer(uintptr(state)))
	if !ddiastBindTable(table, span.base()) {
		ddiastTripInvariant()
		return 0, false
	}
	return table.entries[index].Swap(ddiastEntryPoison), true
}

//go:linkname ddiastTestPoisonEntry github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPoisonEntry
func ddiastTestPoisonEntry(p ddheapunsafe.Pointer) (uint32, uint32, bool) {
	knobs := ddiastTestKnobs.Load()
	span, _, index := ddiastClassify(p, 1)
	if span == nil {
		return 0, 0, false
	}
	mp, processor := ddiastEnter()
	old, ok := ddiastPoisonEntry(span, index)
	if ddiastRecordEntry(old) {
		if mp == nil {
			ddiastRetireWriter(ddiastSlabCount, old, ddiastRetireRecord, knobs)
		} else {
			ddiastRetireWriter(processor, old, ddiastRetireRecord, knobs)
		}
	}
	if mp != nil {
		ddiastLeave(mp, processor)
	} else {
		processor = ddiastSlabCount
	}
	KeepAlive(p)
	return old, processor, ok
}

//go:linkname ddiastTestCompareEntry github.com/DataDog/dd-iast-go/internal/taint/heapranges.testCompareEntry
func ddiastTestCompareEntry(p ddheapunsafe.Pointer, old, next uint32) bool {
	span, _, index := ddiastClassify(p, 1)
	return span != nil && ddiastCompareEntry(span, index, old, next)
}

//go:linkname ddiastTestEntryAt github.com/DataDog/dd-iast-go/internal/taint/heapranges.testEntryAt
//go:nosplit
func ddiastTestEntryAt(address uintptr) (uint32, bool) {
	span := spanOfHeap(address)
	if span == nil || span.elemsize == 0 || address < span.base() || address-span.base() >= uintptr(span.nelems)*span.elemsize {
		return 0, false
	}
	index := span.objIndex(address)
	return ddiastReadEntry(span, uint32(index)), true
}

//go:linkname ddiastTestSlotAllocated github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSlotAllocated
//go:nosplit
func ddiastTestSlotAllocated(address uintptr) bool {
	span := spanOfHeap(address)
	return span != nil && span.elemsize != 0 && address >= span.base() && address-span.base() < uintptr(span.nelems)*span.elemsize && !span.isFree(span.objIndex(address))
}

//go:linkname ddiastTestReadEntry github.com/DataDog/dd-iast-go/internal/taint/heapranges.testReadEntry
func ddiastTestReadEntry(p ddheapunsafe.Pointer) uint32 {
	span, _, index := ddiastClassify(p, 1)
	if span == nil {
		return 0
	}
	return ddiastReadEntry(span, index)
}

//go:linkname ddiastTestSpanState github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSpanState
func ddiastTestSpanState(p ddheapunsafe.Pointer) uint64 {
	span, _, _ := ddiastClassify(p, 1)
	if span == nil {
		return 0
	}
	return span.ddiastTaint.Load()
}

//go:linkname ddiastTestManualSpan github.com/DataDog/dd-iast-go/internal/taint/heapranges.testManualSpan
func ddiastTestManualSpan() ddheapunsafe.Pointer {
	var address uintptr
	systemstack(func() {
		allocation := stackalloc(65536)
		span := spanOf(allocation.lo)
		if span == nil || span.state.get() != mSpanManual {
			stackfree(allocation)
			return
		}
		address = allocation.lo
	})
	return ddheapunsafe.Pointer(address)
}

//go:linkname ddiastTestFreeManualSpan github.com/DataDog/dd-iast-go/internal/taint/heapranges.testFreeManualSpan
func ddiastTestFreeManualSpan(p ddheapunsafe.Pointer) {
	address := uintptr(p)
	systemstack(func() { stackfree(stack{lo: address, hi: address + 65536}) })
}

//go:linkname ddiastTestHeapSpanSize github.com/DataDog/dd-iast-go/internal/taint/heapranges.testHeapSpanSize
func ddiastTestHeapSpanSize(p ddheapunsafe.Pointer) uintptr {
	span := spanOfHeap(uintptr(p))
	if span == nil {
		return 0
	}
	return span.elemsize
}

//go:linkname ddiastTestSpanIdentity github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSpanIdentity
func ddiastTestSpanIdentity(p ddheapunsafe.Pointer) uintptr {
	span, _, _ := ddiastClassify(p, 1)
	return uintptr(ddheapunsafe.Pointer(span))
}

//go:linkname ddiastTestSpanElements github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSpanElements
func ddiastTestSpanElements(p ddheapunsafe.Pointer) uint32 {
	span, _, _ := ddiastClassify(p, 1)
	if span == nil {
		return 0
	}
	return uint32(span.nelems)
}

//go:linkname ddiastTestFreedSpanState github.com/DataDog/dd-iast-go/internal/taint/heapranges.testFreedSpanState
func ddiastTestFreedSpanState(identity uintptr) (bool, bool) {
	span := (*mspan)(ddheapunsafe.Pointer(identity))
	mp := acquirem()
	if span.state.get() == mSpanInUse {
		releasem(mp)
		return false, false
	}
	state := span.ddiastTaint.Load()
	valid := state == 0
	if state != 0 && state&ddiastSpanTagMask == 0 {
		table := (*ddiastTable)(ddheapunsafe.Pointer(uintptr(state)))
		valid = table.base.Load() == 0
	}
	releasem(mp)
	return true, valid
}

//go:linkname ddiastTestTablesCreated github.com/DataDog/dd-iast-go/internal/taint/heapranges.testTablesCreated
func ddiastTestTablesCreated() uint64 { return ddiastTablesCreated.Load() }

//go:linkname ddiastTestStaleSpanTable github.com/DataDog/dd-iast-go/internal/taint/heapranges.testStaleSpanTable
func ddiastTestStaleSpanTable(p ddheapunsafe.Pointer, record uint32) bool {
	span, _, index := ddiastClassify(p, 1)
	if span == nil || span.nelems <= 1 || span.ddiastTaint.Load() != 0 || !ddiastRecordEntry(record) {
		return false
	}
	entry := ddiastAllocateUnits(65)
	address := ddiastSlabAddress(entry)
	if entry == 0 || address == 0 {
		return false
	}
	table := (*ddiastTable)(ddheapunsafe.Pointer(address))
	table.base.Store(uint64(span.base() + pageSize))
	table.entries[index].Store(record)
	return span.ddiastTaint.CompareAndSwap(0, uint64(address))
}

//go:linkname ddiastTestCloneSpanTable github.com/DataDog/dd-iast-go/internal/taint/heapranges.testCloneSpanTable
func ddiastTestCloneSpanTable(dst, src ddheapunsafe.Pointer) bool {
	to, _, _ := ddiastClassify(dst, 1)
	from, _, _ := ddiastClassify(src, 1)
	if to == nil || from == nil || to == from {
		return false
	}
	state := from.ddiastTaint.Load()
	return state != 0 && state&ddiastSpanTagMask == 0 && to.ddiastTaint.CompareAndSwap(0, state)
}

//go:linkname ddiastTestBindTable github.com/DataDog/dd-iast-go/internal/taint/heapranges.testBindTable
func ddiastTestBindTable(entry uint32, base uintptr) bool {
	address := ddiastSlabAddress(entry)
	if address == 0 {
		return false
	}
	return ddiastBindTable((*ddiastTable)(ddheapunsafe.Pointer(address)), base)
}

//go:linkname ddiastTestSpanRead github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSpanRead
func ddiastTestSpanRead(entry uint32) bool {
	address := ddiastSlabAddress(entry)
	if address == 0 {
		return false
	}
	table := (*ddiastTable)(ddheapunsafe.Pointer(address))
	base := table.base.Load()
	if base == 0 {
		return false
	}
	if ddiastReadEntryState(0, uintptr(base), 1, 0) != 0 ||
		ddiastReadEntryState(ddiastSpanPoison, uintptr(base), 1, 0) != ddiastEntryPoison {
		return false
	}
	inline := uint64(41)<<32 | ddiastSpanInline
	if ddiastReadEntryState(inline, uintptr(base), 1, 0) != 41 ||
		ddiastReadEntryState(inline, uintptr(base), 1, 1) != 0 ||
		ddiastReadEntryState(inline, uintptr(base), 2, 0) != 0 {
		return false
	}
	table.entries[0].Store(42)
	table.entries[1].Store(43)
	state := uint64(address)
	if ddiastReadEntryState(state, uintptr(base), 2, 0) != 42 ||
		ddiastReadEntryState(state, uintptr(base), 2, 1) != 43 ||
		ddiastReadEntryState(state, uintptr(base), 1, 0) != 42 ||
		ddiastReadEntryState(state, uintptr(base), 1, 1) != 0 {
		return false
	}
	return ddiastReadEntryState(state, uintptr(base)^0x300000, 1, 0) == 0
}

//go:linkname ddiastTestTableBase github.com/DataDog/dd-iast-go/internal/taint/heapranges.testTableBase
func ddiastTestTableBase(entry uint32) uint64 {
	address := ddiastSlabAddress(entry)
	if address == 0 {
		return 0
	}
	return (*ddiastTable)(ddheapunsafe.Pointer(address)).base.Load()
}

//go:linkname ddiastTestTableEntry github.com/DataDog/dd-iast-go/internal/taint/heapranges.testTableEntry
func ddiastTestTableEntry(entry, slot uint32, value uint32, write bool) uint32 {
	address := ddiastSlabAddress(entry)
	if address == 0 || slot >= 1024 {
		return 0
	}
	table := (*ddiastTable)(ddheapunsafe.Pointer(address))
	if write {
		table.entries[slot].Store(value)
	}
	return table.entries[slot].Load()
}

var (
	_ [24 - ddheapunsafe.Sizeof(ddiastRange{})]byte
	_ [ddheapunsafe.Sizeof(ddiastRange{}) - 24]byte
	_ [0 - ddheapunsafe.Offsetof(ddiastRange{}.offset)]byte
	_ [ddheapunsafe.Offsetof(ddiastRange{}.offset) - 0]byte
	_ [4 - ddheapunsafe.Offsetof(ddiastRange{}.length)]byte
	_ [ddheapunsafe.Offsetof(ddiastRange{}.length) - 4]byte
	_ [8 - ddheapunsafe.Offsetof(ddiastRange{}.origin)]byte
	_ [ddheapunsafe.Offsetof(ddiastRange{}.origin) - 8]byte
	_ [16 - ddheapunsafe.Offsetof(ddiastRange{}.snapshot)]byte
	_ [ddheapunsafe.Offsetof(ddiastRange{}.snapshot) - 16]byte
	_ [20 - ddheapunsafe.Offsetof(ddiastRange{}.marks)]byte
	_ [ddheapunsafe.Offsetof(ddiastRange{}.marks) - 20]byte
	_ [21 - ddheapunsafe.Offsetof(ddiastRange{}.flags)]byte
	_ [ddheapunsafe.Offsetof(ddiastRange{}.flags) - 21]byte
	_ [128 - ddheapunsafe.Sizeof(ddiastRecord{})]byte
	_ [ddheapunsafe.Sizeof(ddiastRecord{}) - 128]byte
	_ [6 - ddheapunsafe.Offsetof(ddiastRecord{}.records)]byte
	_ [ddheapunsafe.Offsetof(ddiastRecord{}.records) - 6]byte
	_ [4160 - ddheapunsafe.Sizeof(ddiastTable{})]byte
	_ [ddheapunsafe.Sizeof(ddiastTable{}) - 4160]byte
)

//go:nosplit
func ddiastClassify(p ddheapunsafe.Pointer, n uintptr) (*mspan, uintptr, uint32) {
	if p == nil || n == 0 {
		return nil, 0, 0
	}
	address := uintptr(p)
	span := spanOfHeap(address)
	if span == nil || span.isUserArenaChunk || span.elemsize == 0 || uint64(span.elemsize) > uint64(^uint32(0)) {
		return nil, 0, 0
	}
	index := span.objIndex(address)
	if index >= uintptr(span.nelems) || index >= 1024 {
		return nil, 0, 0
	}
	start := span.base() + index*span.elemsize
	offset := address - start
	if address < start || offset >= span.elemsize || n > span.elemsize-offset || n > span.limit-address {
		return nil, 0, 0
	}
	return span, offset, uint32(index)
}

//go:linkname ddiastMayHaveTaint github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenMayHaveTaint
//go:nosplit
func ddiastMayHaveTaint(p ddheapunsafe.Pointer, n uintptr) bool {
	if gate := ddiastHeapGate.Load(); gate != 1 {
		if gate != 0 {
			return false
		}
		start, end := ddiastProbeStart.Load(), ddiastProbeEnd.Load()
		address := uintptr(p)
		if start == 0 || address < start || address >= end || n > end-address {
			return false
		}
	}
	span, _, index := ddiastClassify(p, n)
	if span == nil {
		return false
	}
	entry := ddiastReadEntry(span, index)
	KeepAlive(p)
	return entry != 0 && entry != ddiastEntryPrivate
}

//go:nosplit
func ddiastChainAny(entry uint32, offset, length uintptr) bool {
	start := uint64(offset)
	end := start + uint64(length)
	for records := 0; records < 16 && entry != 0; records++ {
		if entry == ddiastEntryPoison || entry == ddiastEntryPrivate || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-2 {
			return true
		}
		address := ddiastSlabAddress(entry)
		if address == 0 {
			return true
		}
		record := (*ddiastRecord)(ddheapunsafe.Pointer(address))
		if record.count == 0 || record.count > 4 {
			return true
		}
		for i := uint8(0); i < record.count; i++ {
			r := &record.ranges[i]
			if r.length != 0 && uint64(r.offset) < end && start < uint64(r.offset)+uint64(r.length) {
				return true
			}
		}
		entry = record.next.Load()
	}
	return entry != 0
}

//go:linkname ddiastAny github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenAny
//go:nosplit
func ddiastAny(p ddheapunsafe.Pointer, n uintptr) bool {
	if gate := ddiastHeapGate.Load(); gate != 1 {
		if gate != 0 {
			return false
		}
		start, end := ddiastProbeStart.Load(), ddiastProbeEnd.Load()
		address := uintptr(p)
		if start == 0 || address < start || address >= end || n > end-address {
			return false
		}
	}
	span, offset, index := ddiastClassify(p, n)
	if span == nil {
		return false
	}
	mp, processor := ddiastEnter()
	entry := ddiastReadEntry(span, index)
	if mp == nil {
		KeepAlive(p)
		return entry != 0 && entry != ddiastEntryPrivate
	}
	result := entry == ddiastEntryPoison || (entry != 0 && entry != ddiastEntryPrivate && ddiastChainAny(entry, offset, n))
	ddiastLeave(mp, processor)
	KeepAlive(p)
	return result
}

var (
	ddiastRangesCollapsed ddheapatomic.Uint64
	ddiastSnapshotAreas   [64]ddheapatomic.Uint64
	ddiastSnapshotCursor  [64]ddheapatomic.Uint64
	ddiastOwners          [64]ddheapatomic.Uint64
)

const (
	ddiastOriginGenerationMask = uint64(1<<40 - 1)
	ddiastOriginSlotShift      = 40
	ddiastSnapshotEntryMask    = uint64(1<<24 - 1)
	ddiastSnapshotSize         = uint64(64 << 10)
	ddiastSnapshotBusy         = ^uint64(0)
)

//go:nosplit
func ddiastUnknownRange(output *[65]ddiastOutputRange, length uintptr) uint32 {
	output[0] = ddiastOutputRange{length: uint32(length)}
	return 1
}

//go:nosplit
func ddiastAppendRange(output *[65]ddiastOutputRange, count uint32, r ddiastOutputRange, length uintptr, limit uint32) (uint32, bool) {
	if count != 0 {
		previous := &output[count-1]
		end := uint64(previous.offset) + uint64(previous.length)
		if uint64(r.offset) < end {
			ddiastRangesCollapsed.Add(1)
			return ddiastUnknownRange(output, length), false
		}
		if uint64(r.offset) == end && previous.origin == r.origin && previous.marks == r.marks && previous.flags == r.flags {
			previous.length += r.length
			return count, true
		}
	}
	if limit == 0 || limit > uint32(len(output)) {
		limit = uint32(len(output))
	}
	if count >= limit {
		previous := &output[count-1]
		*previous = ddiastOutputRange{offset: previous.offset, length: uint32(length) - previous.offset}
		ddiastRangesCollapsed.Add(1)
		return count, false
	}
	output[count] = r
	return count + 1, true
}

//go:nosplit
func ddiastSnapshotAddress(r *ddiastRange, begin, length uint64) uintptr {
	generation := r.origin & ddiastOriginGenerationMask
	if generation == 0 {
		return 0
	}
	slot := (r.origin >> ddiastOriginSlotShift) & 63
	descriptor := ddiastSnapshotAreas[slot].Load()
	if descriptor == ddiastSnapshotBusy || descriptor>>24 != generation {
		return 0
	}
	entry := uint32(descriptor & ddiastSnapshotEntryMask)
	if entry == 0 || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-1024 {
		return 0
	}
	snapshot := uint64(r.snapshot) + begin
	if snapshot > ddiastSnapshotSize || length > ddiastSnapshotSize-snapshot {
		return 0
	}
	address := ddiastSlabAddress(entry)
	if address == 0 {
		return 0
	}
	return address + uintptr(snapshot)
}

//go:nosplit
func ddiastSnapshotEqual(address, snapshot uintptr, length uint64) bool {
	for i := uint64(0); i < length; i++ {
		if *(*byte)(ddheapunsafe.Pointer(address + uintptr(i))) != *(*byte)(ddheapunsafe.Pointer(snapshot + uintptr(i))) {
			return false
		}
	}
	return true
}

//go:nosplit
func ddiastChainRanges(entry uint32, offset, length uintptr, source ddheapunsafe.Pointer, output *[65]ddiastOutputRange, knobs, limit uint32) uint32 {
	start, end := uint64(offset), uint64(offset)+uint64(length)
	var count uint32
	budget := ddiastSnapshotSize
	for records := 0; records < 16 && entry != 0; records++ {
		if entry == ddiastEntryPoison || entry == ddiastEntryPrivate || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-2 {
			return ddiastUnknownRange(output, length)
		}
		address := ddiastSlabAddress(entry)
		if address == 0 {
			return ddiastUnknownRange(output, length)
		}
		record := (*ddiastRecord)(ddheapunsafe.Pointer(address))
		if record.count == 0 || record.count > 4 {
			return ddiastUnknownRange(output, length)
		}
		for i := uint8(0); i < record.count; i++ {
			r := &record.ranges[i]
			lo, hi := uint64(r.offset), uint64(r.offset)+uint64(r.length)
			if r.length == 0 || lo >= end || hi <= start {
				continue
			}
			if lo < start {
				lo = start
			}
			if hi > end {
				hi = end
			}
			item := ddiastOutputRange{offset: uint32(lo - start), length: uint32(hi - lo), origin: r.origin, marks: r.marks, flags: r.flags}
			var verified uint64
			if record.kind > 2 || r.origin&ddiastOriginGenerationMask == 0 {
				item.origin, item.marks = item.origin&ddiastSensitive, 0
			}
			if knobs&ddiastKnobNoSnapshots != 0 && (record.kind == 2 || r.flags&ddiastFlagExposedPath != 0) {
				item.origin, item.marks = item.origin&ddiastSensitive, 0
				verified = uint64(item.length)
			} else if record.kind == 2 {
				verified = uint64(item.length)
				if verified > budget {
					verified = budget
				}
				snapshot := ddiastSnapshotAddress(r, lo-uint64(r.offset), verified)
				if snapshot == 0 || !ddiastSnapshotEqual(uintptr(source)+uintptr(item.offset), snapshot, verified) {
					item.origin, item.marks = item.origin&ddiastSensitive, 0
				}
				budget -= verified
				if verified == 0 {
					item.origin, item.marks = item.origin&ddiastSensitive, 0
				} else if verified < uint64(item.length) {
					item.length = uint32(verified)
				}
			}
			var ok bool
			count, ok = ddiastAppendRange(output, count, item, length, limit)
			if !ok {
				return count
			}
			if record.kind == 2 && verified != 0 && verified < hi-lo {
				tail := ddiastOutputRange{offset: item.offset + item.length, length: uint32(hi - lo - verified), origin: r.origin & ddiastSensitive, flags: r.flags}
				count, ok = ddiastAppendRange(output, count, tail, length, limit)
				if !ok {
					return count
				}
			}
		}
		entry = record.next.Load()
		if entry != 0 && knobs&ddiastKnobPauseReader != 0 {
			ddiastKnobWaitReader(knobs)
		}
	}
	if entry != 0 {
		return ddiastUnknownRange(output, length)
	}
	return count
}

//go:linkname ddiastRanges github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenRanges
//go:nosplit
func ddiastRanges(p ddheapunsafe.Pointer, n uintptr, out ddheapunsafe.Pointer) uint32 {
	if gate := ddiastHeapGate.Load(); gate != 1 {
		if gate != 0 {
			return 0
		}
		start, end := ddiastProbeStart.Load(), ddiastProbeEnd.Load()
		address := uintptr(p)
		if start == 0 || address < start || address >= end || n > end-address {
			return 0
		}
	}
	span, offset, index := ddiastClassify(p, n)
	if span == nil {
		return 0
	}
	knobs := ddiastTestKnobs.Load()
	var limit uint32
	if knobs&ddiastKnobRangeLimit != 0 {
		limit = ddiastKnobGetRangeLimit()
	}
	output := (*[65]ddiastOutputRange)(out)
	mp, processor := ddiastEnter()
	entry := ddiastReadEntry(span, index)
	var count uint32
	if entry != 0 && entry != ddiastEntryPrivate {
		if mp == nil || entry == ddiastEntryPoison {
			count = ddiastUnknownRange(output, n)
		} else {
			count = ddiastChainRanges(entry, offset, n, p, output, knobs, limit)
		}
	}
	if mp != nil {
		ddiastLeave(mp, processor)
	}
	KeepAlive(p)
	return count
}

func ddiastSetTestKnob(payload *ddheapatomic.Uint32, bit, value uint32) {
	payload.Store(value)
	if value == 0 {
		ddiastTestKnobs.And(^bit)
	} else {
		ddiastTestKnobs.Or(bit)
	}
}

//go:noinline
//go:nosplit
func ddiastKnobGetRangeLimit() uint32 { return ddiastRangeLimit.Load() }

//go:noinline
//go:nosplit
func ddiastKnobFailClear(attempt uint32) bool { return attempt < ddiastClearFailures.Load() }

//go:noinline
//go:nosplit
func ddiastKnobFailSet(attempt uint32) bool { return attempt < ddiastSetFailures.Load() }

//go:noinline
//go:nosplit
func ddiastKnobFailCopy(attempt uint32) bool { return attempt < ddiastCopyFailures.Load() }

//go:noinline
//go:nosplit
func ddiastKnobFailMap(attempt uint32) bool { return attempt < ddiastMapFailures.Load() }

//go:noinline
//go:nosplit
func ddiastKnobFailMark(attempt uint32) bool { return attempt < ddiastMarkFailures.Load() }

//go:linkname ddiastTestMarkFailures github.com/DataDog/dd-iast-go/internal/taint/heapranges.testMarkFailures
func ddiastTestMarkFailures(count uint32) {
	ddiastSetTestKnob(&ddiastMarkFailures, ddiastKnobMarkFailures, count)
}

//go:linkname ddiastTestWriteNoEntry github.com/DataDog/dd-iast-go/internal/taint/heapranges.testWriteNoEntry
func ddiastTestWriteNoEntry(value uint32) {
	ddiastSetTestKnob(&ddiastWriteNoEntry, ddiastKnobWriteNoEntry, value)
}

//go:linkname ddiastTestClearFailures github.com/DataDog/dd-iast-go/internal/taint/heapranges.testClearFailures
func ddiastTestClearFailures(count uint32) {
	ddiastSetTestKnob(&ddiastClearFailures, ddiastKnobClearFailures, count)
}

//go:linkname ddiastTestSetFailures github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSetFailures
func ddiastTestSetFailures(count uint32) {
	ddiastSetTestKnob(&ddiastSetFailures, ddiastKnobSetFailures, count)
}

//go:linkname ddiastTestCopyFailures github.com/DataDog/dd-iast-go/internal/taint/heapranges.testCopyFailures
func ddiastTestCopyFailures(count uint32) {
	ddiastSetTestKnob(&ddiastCopyFailures, ddiastKnobCopyFailures, count)
}

//go:linkname ddiastTestMapFailures github.com/DataDog/dd-iast-go/internal/taint/heapranges.testMapFailures
func ddiastTestMapFailures(count uint32) {
	ddiastSetTestKnob(&ddiastMapFailures, ddiastKnobMapFailures, count)
}

//go:linkname ddiastTestSnapshotsOff github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSnapshotsOff
func ddiastTestSnapshotsOff(value uint32) {
	ddiastSetTestKnob(&ddiastSnapshotsOff, ddiastKnobNoSnapshots, value)
}

//go:nosplit
func ddiastAppendWriteRange(work *[64]ddiastRange, count uint32, item ddiastRange, kind uint8, extent uint32) (uint32, bool) {
	if count > 64 {
		return 0, false
	}
	if item.length == 0 {
		return count, true
	}
	if count != 0 {
		previous := (*ddiastRange)(ddheapunsafe.Add(ddheapunsafe.Pointer(work), uintptr(count-1)*ddheapunsafe.Sizeof(ddiastRange{})))
		end := uint64(previous.offset) + uint64(previous.length)
		if uint64(item.offset) < end {
			return count, false
		}
		contiguousSnapshot := uint64(previous.snapshot)+uint64(previous.length) == uint64(item.snapshot) ||
			(previous.snapshot == ^uint32(0) && item.snapshot == ^uint32(0))
		if uint64(item.offset) == end && previous.origin == item.origin && previous.marks == item.marks && previous.flags == item.flags &&
			(kind != 2 || previous.origin&ddiastOriginGenerationMask == 0 || contiguousSnapshot) {
			previous.length += item.length
			return count, true
		}
	}
	if count == uint32(len(work)) {
		previous := (*ddiastRange)(ddheapunsafe.Add(ddheapunsafe.Pointer(work), uintptr(count-1)*ddheapunsafe.Sizeof(ddiastRange{})))
		*previous = ddiastRange{offset: previous.offset, length: extent - previous.offset, origin: ddiastSensitive}
		return count, false
	}
	*(*ddiastRange)(ddheapunsafe.Add(ddheapunsafe.Pointer(work), uintptr(count)*ddheapunsafe.Sizeof(ddiastRange{}))) = item
	return count + 1, true
}

//go:nosplit
func ddiastPrepareClear(entry uint32, start, end, extent uint32, work *[64]ddiastRange) (uint32, uint8, bool, bool) {
	var count uint32
	var kind uint8
	var changed bool
	var lastEnd uint64
	for records := 0; records < 16 && entry != 0; records++ {
		if !ddiastRecordEntry(entry) || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-2 {
			return 0, 0, false, false
		}
		address := ddiastSlabAddress(entry)
		if address == 0 {
			return 0, 0, false, false
		}
		record := (*ddiastRecord)(ddheapunsafe.Pointer(address))
		if record.count == 0 || record.count > 4 || record.kind > 2 || (records != 0 && record.kind != kind) {
			return 0, 0, false, false
		}
		kind = record.kind
		for i := uint8(0); i < record.count; i++ {
			item := record.ranges[i]
			itemEnd := uint64(item.offset) + uint64(item.length)
			if item.length == 0 || uint64(item.offset) < lastEnd || itemEnd > uint64(extent) {
				return 0, 0, false, false
			}
			lastEnd = itemEnd
			if itemEnd <= uint64(start) || item.offset >= end || item.flags&ddiastFlagConflict != 0 {
				var ok bool
				count, ok = ddiastAppendWriteRange(work, count, item, kind, extent)
				if !ok {
					return count, kind, changed, true
				}
				continue
			}
			changed = true
			if item.offset < start {
				left := item
				left.length = start - item.offset
				var ok bool
				count, ok = ddiastAppendWriteRange(work, count, left, kind, extent)
				if !ok {
					return count, kind, changed, true
				}
			}
			if itemEnd > uint64(end) {
				right := item
				delta := end - item.offset
				right.offset = end
				right.length = uint32(itemEnd - uint64(end))
				if right.snapshot != ^uint32(0) {
					if uint64(right.snapshot)+uint64(delta) > uint64(^uint32(0)) {
						right.origin, right.marks, right.snapshot = 0, 0, 0
					} else {
						right.snapshot += delta
					}
				}
				var ok bool
				count, ok = ddiastAppendWriteRange(work, count, right, kind, extent)
				if !ok {
					return count, kind, changed, true
				}
			}
		}
		entry = record.next.Load()
	}
	if entry != 0 {
		return 0, 0, false, false
	}
	return count, kind, changed, true
}

//go:nosplit
func ddiastBuildWriteChain(work *[64]ddiastRange, count uint32, kind uint8, processor, knobs uint32) (uint32, bool) {
	var next uint32
	var records uint8
	for count != 0 {
		first := uint32(0)
		if count > 4 {
			first = count - 4
		}
		entry := ddiastAllocateRecord(processor)
		address := ddiastSlabAddress(entry)
		if entry == 0 || address == 0 || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-2 {
			if next != 0 {
				ddiastRetireWriter(processor, next, ddiastRetireRecord, knobs)
			}
			return 0, false
		}
		record := (*ddiastRecord)(ddheapunsafe.Pointer(address))
		record.next.Store(next)
		record.count = uint8(count - first)
		record.kind = kind
		records++
		record.records = records
		for i := first; i < count; i++ {
			record.ranges[i-first] = work[i]
		}
		next = entry
		count = first
	}
	return next, true
}

//go:linkname ddiastClear github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenClear
//go:nosplit
func ddiastClear(p ddheapunsafe.Pointer, n uintptr, scratch ddheapunsafe.Pointer) {
	gate := ddiastHeapGate.Load()
	if gate != 1 {
		start, end := ddiastProbeStart.Load(), ddiastProbeEnd.Load()
		address := uintptr(p)
		if gate != 0 || start == 0 || address < start || address >= end || n > end-address {
			return
		}
	}
	knobs := ddiastTestKnobs.Load()
	span, offset, index := ddiastClassify(p, n)
	if span == nil {
		return
	}
	mp, processor := ddiastEnterWriter(knobs)
	if mp == nil {
		if ddiastRecordEntry(ddiastReadEntry(span, index)) {
			ddiastPoisonNoProcessor(span, index, knobs)
		}
		KeepAlive(p)
		return
	}
	work := (*[64]ddiastRange)(scratch)
	for attempt := 0; attempt < 4; attempt++ {
		old := ddiastReadEntry(span, index)
		if old == 0 || old == ddiastEntryPrivate || old == ddiastEntryPoison {
			break
		}
		count, kind, changed, ok := ddiastPrepareClear(old, uint32(offset), uint32(offset+n), uint32(span.elemsize), work)
		if !ok {
			ddiastPoisonAndRetire(span, index, processor, knobs)
			break
		}
		if !changed {
			break
		}
		next, ok := ddiastBuildWriteChain(work, count, kind, processor, knobs)
		if !ok {
			ddiastCountDrop(processor)
			ddiastPoisonAndRetire(span, index, processor, knobs)
			break
		}
		if count == 0 && kind == 1 {
			next = ddiastEntryPrivate
		}
		fail := false
		if knobs&ddiastKnobClearFailures != 0 {
			fail = ddiastKnobFailClear(uint32(attempt))
		}
		if !fail && ddiastPublishEntry(span, index, old, next, processor, knobs) {
			break
		}
		if ddiastRecordEntry(next) {
			ddiastRetireWriter(processor, next, ddiastRetireRecord, knobs)
		}
		if attempt == 3 {
			ddiastPoisonAndRetire(span, index, processor, knobs)
		}
	}
	ddiastLeave(mp, processor)
	KeepAlive(p)
}

// ddiastPrepareMark reports the new chain length, the record kind, whether the
// chain changed, whether the interval holds a marked range, and whether the
// chain is valid.
//
//go:nosplit
func ddiastPrepareMark(entry uint32, start, end, extent uint32, marks uint8, work *[64]ddiastRange) (uint32, uint8, bool, bool, bool) {
	var count uint32
	var kind uint8
	var changed, marked bool
	var lastEnd uint64
	for records := 0; records < 16 && entry != 0; records++ {
		if !ddiastRecordEntry(entry) || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-2 {
			return 0, 0, false, false, false
		}
		address := ddiastSlabAddress(entry)
		if address == 0 {
			return 0, 0, false, false, false
		}
		record := (*ddiastRecord)(ddheapunsafe.Pointer(address))
		if record.count == 0 || record.count > 4 || record.kind > 2 || (records != 0 && record.kind != kind) {
			return 0, 0, false, false, false
		}
		kind = record.kind
		for i := uint8(0); i < record.count; i++ {
			item := record.ranges[i]
			itemEnd := uint64(item.offset) + uint64(item.length)
			if item.length == 0 || uint64(item.offset) < lastEnd || itemEnd > uint64(extent) {
				return 0, 0, false, false, false
			}
			lastEnd = itemEnd
			inside := itemEnd > uint64(start) && item.offset < end
			known := item.flags&ddiastFlagConflict == 0 && item.origin&ddiastOriginGenerationMask != 0
			if !inside || !known || item.marks&marks == marks {
				marked = marked || (inside && known)
				var ok bool
				count, ok = ddiastAppendWriteRange(work, count, item, kind, extent)
				if !ok {
					return 0, 0, false, false, false
				}
				continue
			}
			lo, hi := item.offset, uint32(itemEnd)
			if lo < start {
				lo = start
				var ok bool
				count, ok = ddiastAppendWriteRange(work, count, ddiastSetPiece(item, item.offset, start), kind, extent)
				if !ok {
					return 0, 0, false, false, false
				}
			}
			if hi > end {
				hi = end
			}
			piece := ddiastSetPiece(item, lo, hi)
			if piece.origin&ddiastOriginGenerationMask != 0 {
				piece.marks |= marks
				marked = true
			}
			changed = true
			var ok bool
			count, ok = ddiastAppendWriteRange(work, count, piece, kind, extent)
			if !ok {
				return 0, 0, false, false, false
			}
			if itemEnd > uint64(end) {
				count, ok = ddiastAppendWriteRange(work, count, ddiastSetPiece(item, end, uint32(itemEnd)), kind, extent)
				if !ok {
					return 0, 0, false, false, false
				}
			}
		}
		entry = record.next.Load()
	}
	if entry != 0 {
		return 0, 0, false, false, false
	}
	return count, kind, changed, marked, true
}

// ddiastMark adds the mark bits to each range of known origin in the
// interval. A failure poisons the object, because a partial mark is not
// permitted.
//
//go:linkname ddiastMark github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenMark
//go:nosplit
func ddiastMark(p ddheapunsafe.Pointer, n uintptr, marks uint8, scratch ddheapunsafe.Pointer) bool {
	gate := ddiastHeapGate.Load()
	if gate != 1 {
		start, end := ddiastProbeStart.Load(), ddiastProbeEnd.Load()
		address := uintptr(p)
		if gate != 0 || start == 0 || address < start || address >= end || n > end-address {
			return false
		}
	}
	if marks == 0 {
		return false
	}
	knobs := ddiastTestKnobs.Load()
	span, offset, index := ddiastClassify(p, n)
	if span == nil {
		return false
	}
	mp, processor := ddiastEnterWriter(knobs)
	if mp == nil {
		if ddiastRecordEntry(ddiastReadEntry(span, index)) {
			ddiastPoisonNoProcessor(span, index, knobs)
		}
		KeepAlive(p)
		return false
	}
	work := (*[64]ddiastRange)(scratch)
	result := false
	for attempt := 0; attempt < 4; attempt++ {
		old := ddiastReadEntry(span, index)
		if old == 0 || old == ddiastEntryPrivate || old == ddiastEntryPoison {
			break
		}
		count, kind, changed, marked, ok := ddiastPrepareMark(old, uint32(offset), uint32(offset+n), uint32(span.elemsize), marks, work)
		if !ok {
			ddiastPoisonAndRetire(span, index, processor, knobs)
			break
		}
		if !changed {
			result = marked
			break
		}
		next, ok := ddiastBuildWriteChain(work, count, kind, processor, knobs)
		if !ok {
			ddiastCountDrop(processor)
			ddiastPoisonAndRetire(span, index, processor, knobs)
			break
		}
		fail := false
		if knobs&ddiastKnobMarkFailures != 0 {
			fail = ddiastKnobFailMark(uint32(attempt))
		}
		if !fail && ddiastPublishEntry(span, index, old, next, processor, knobs) {
			result = marked
			break
		}
		if ddiastRecordEntry(next) {
			ddiastRetireWriter(processor, next, ddiastRetireRecord, knobs)
		}
		if attempt == 3 {
			ddiastPoisonAndRetire(span, index, processor, knobs)
		}
	}
	ddiastLeave(mp, processor)
	KeepAlive(p)
	return result
}

type ddiastSetWork struct {
	work      *[64]ddiastRange
	count     uint32
	start     uint32
	end       uint32
	extent    uint32
	known     uint32
	snapshot  uint32
	kind      uint8
	origin    uint64
	complete  bool
	conflict  bool
	collapsed bool
	invalid   bool
}

//go:nosplit
func ddiastSetAppend(ctx *ddiastSetWork, item ddiastRange) {
	if ctx.collapsed || item.length == 0 {
		return
	}
	count, ok := ddiastAppendWriteRange(ctx.work, ctx.count, item, ctx.kind, ctx.extent)
	ctx.count = count
	if !ok {
		ctx.collapsed = true
		if count != 64 {
			ctx.complete = false
			ctx.invalid = true
		} else {
			last := (*ddiastRange)(ddheapunsafe.Add(ddheapunsafe.Pointer(ctx.work), uintptr(count-1)*ddheapunsafe.Sizeof(ddiastRange{})))
			if last.offset < ctx.end {
				ctx.complete = false
			}
		}
	}
}

//go:nosplit
func ddiastSetNew(ctx *ddiastSetWork, begin, end uint32, flags uint8) {
	if begin >= end {
		return
	}
	knownEnd := uint64(ctx.start) + uint64(ctx.known)
	if uint64(begin) < knownEnd {
		limit := uint64(end)
		if limit > knownEnd {
			limit = knownEnd
		}
		item := ddiastRange{offset: begin, length: uint32(limit - uint64(begin)), origin: ctx.origin, flags: flags}
		if ctx.kind == 2 {
			item.snapshot = ctx.snapshot
			if ctx.snapshot != ^uint32(0) {
				item.snapshot += begin - ctx.start
			}
		}
		ddiastSetAppend(ctx, item)
		begin = uint32(limit)
	}
	if begin < end {
		ddiastSetAppend(ctx, ddiastRange{offset: begin, length: end - begin, origin: ctx.origin & ddiastSensitive, flags: flags})
		ctx.complete = false
	}
}

//go:nosplit
func ddiastSetPiece(item ddiastRange, begin, end uint32) ddiastRange {
	delta := begin - item.offset
	item.offset = begin
	item.length = end - begin
	if item.snapshot == ^uint32(0) {
		return item
	}
	if uint64(item.snapshot)+uint64(delta) > uint64(^uint32(0)) {
		item.origin, item.marks, item.snapshot = 0, 0, 0
	} else {
		item.snapshot += delta
	}
	return item
}

//go:nosplit
func ddiastPrepareSet(entry uint32, ctx *ddiastSetWork) bool {
	cursor := ctx.start
	var lastEnd uint64
	for records := 0; records < 16 && entry != 0; records++ {
		if !ddiastRecordEntry(entry) || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-2 {
			return false
		}
		address := ddiastSlabAddress(entry)
		if address == 0 {
			return false
		}
		record := (*ddiastRecord)(ddheapunsafe.Pointer(address))
		if record.count == 0 || record.count > 4 || record.kind != ctx.kind {
			return false
		}
		for i := uint8(0); i < record.count; i++ {
			item := record.ranges[i]
			itemEnd := uint64(item.offset) + uint64(item.length)
			if item.length == 0 || uint64(item.offset) < lastEnd || itemEnd > uint64(ctx.extent) {
				return false
			}
			lastEnd = itemEnd
			if itemEnd <= uint64(ctx.start) {
				ddiastSetAppend(ctx, item)
				continue
			}
			if item.offset >= ctx.end {
				if cursor < ctx.end {
					ddiastSetNew(ctx, cursor, ctx.end, 0)
					cursor = ctx.end
				}
				ddiastSetAppend(ctx, item)
				continue
			}
			if item.offset < ctx.start {
				ddiastSetAppend(ctx, ddiastSetPiece(item, item.offset, ctx.start))
			}
			lo := item.offset
			if lo < ctx.start {
				lo = ctx.start
			}
			hi := uint32(itemEnd)
			if hi > ctx.end {
				hi = ctx.end
			}
			if cursor < lo {
				ddiastSetNew(ctx, cursor, lo, 0)
			}
			generation := item.origin & ddiastOriginGenerationMask
			ownerMask := uint64(1<<46 - 1)
			if item.flags&ddiastFlagConflict != 0 || generation == 0 {
				piece := ddiastSetPiece(item, lo, hi)
				piece.origin |= ctx.origin & ddiastSensitive
				ddiastSetAppend(ctx, piece)
				ctx.complete = false
			} else if item.origin&ownerMask != ctx.origin&ownerMask &&
				ddiastOwnerLive(uint32(item.origin>>ddiastOriginSlotShift&63), generation) {
				piece := ddiastRange{offset: lo, length: hi - lo, origin: (item.origin | ctx.origin) & ddiastSensitive, flags: item.flags | ddiastFlagConflict}
				ddiastSetAppend(ctx, piece)
				ctx.complete = false
				ctx.conflict = true
			} else {
				ddiastSetNew(ctx, lo, hi, item.flags&ddiastFlagExposedPath)
			}
			cursor = hi
			if itemEnd > uint64(ctx.end) {
				ddiastSetAppend(ctx, ddiastSetPiece(item, ctx.end, uint32(itemEnd)))
			}
		}
		entry = record.next.Load()
	}
	if entry != 0 {
		return false
	}
	if cursor < ctx.end {
		ddiastSetNew(ctx, cursor, ctx.end, 0)
	}
	return !ctx.invalid
}

//go:nosplit
func ddiastPoisonAndRetire(span *mspan, index, processor, knobs uint32) {
	old, ok := ddiastPoisonEntry(span, index)
	if ok && ddiastRecordEntry(old) {
		ddiastRetireWriter(processor, old, ddiastRetireRecord, knobs)
	}
}

// ddiastCountDrop counts 1 write operation that lost labels because the store
// had no free range record. The caller holds its thread on the processor, so
// the counter of the processor needs no atomic add. Many threads can have no
// processor at the same time, so their counter does.
//
//go:nosplit
func ddiastCountDrop(processor uint32) {
	if processor < ddiastSlabCount {
		state := &ddiastRetireState[processor]
		state.dropped.Store(state.dropped.Load() + 1)
		return
	}
	ddiastNoPDrop.Add(1)
}

// ddiastPoisonNoProcessor poisons an object for a write path that has no
// processor. It counts 1 drop only when the object had labels: with no
// processor the write path cannot read the labels of a source, so it cannot
// know if an object with no label lost some. The add is atomic because many
// threads can have no processor at the same time.
//
//go:nosplit
func ddiastPoisonNoProcessor(span *mspan, index, knobs uint32) {
	if old, ok := ddiastPoisonEntry(span, index); ok && ddiastRecordEntry(old) {
		ddiastNoPDrop.Add(1)
		ddiastRetireWriter(ddiastSlabCount, old, ddiastRetireRecord, knobs)
	}
}

//go:linkname ddiastSet github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenSet
//go:nosplit
func ddiastSet(p ddheapunsafe.Pointer, n uintptr, origin uint64, requestedKind uint8, scratch ddheapunsafe.Pointer) uint8 {
	gate := ddiastHeapGate.Load()
	if gate != 1 {
		start, end := ddiastProbeStart.Load(), ddiastProbeEnd.Load()
		address := uintptr(p)
		if gate != 0 || start == 0 || address < start || address >= end || n > end-address {
			return 0
		}
	}
	if requestedKind > 3 {
		return 0
	}
	knobs := ddiastTestKnobs.Load()
	span, offset, index := ddiastClassify(p, n)
	if span == nil {
		return 0
	}
	mp, processor := ddiastEnterWriter(knobs)
	if mp == nil {
		old := ddiastReadEntry(span, index)
		if ddiastRecordEntry(old) {
			ddiastPoisonNoProcessor(span, index, knobs)
		}
		KeepAlive(p)
		return 0
	}
	work := (*[64]ddiastRange)(scratch)
	var snapshot, snapshotKnown uint32
	var snapDone, conflict bool
	var result uint8
	for attempt := 0; attempt < 4; attempt++ {
		old := ddiastReadEntry(span, index)
		if old == ddiastEntryPoison {
			break
		}
		kind := requestedKind
		chain := old
		if old == ddiastEntryPrivate {
			chain = 0
			if requestedKind != 2 {
				kind = 1
			}
		} else if old != 0 {
			if (old-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-2 {
				ddiastPoisonAndRetire(span, index, processor, knobs)
				break
			}
			address := ddiastSlabAddress(old)
			if address == 0 {
				ddiastPoisonAndRetire(span, index, processor, knobs)
				break
			}
			kind = (*ddiastRecord)(ddheapunsafe.Pointer(address)).kind
			if kind > 2 || (kind != 2 && requestedKind == 2) {
				ddiastPoisonAndRetire(span, index, processor, knobs)
				break
			}
		} else if requestedKind == 3 {
			// An object with no record is memory that the application can write.
			kind = 2
		}
		known := uint32(n)
		snapshotForWrite := snapshot
		snapshotsOff := knobs&ddiastKnobNoSnapshots != 0
		if kind == 2 && !snapshotsOff {
			if !snapDone {
				snapDone = true
				length := n
				if uint64(length) > ddiastSnapshotSize {
					length = uintptr(ddiastSnapshotSize)
				}
				generation := origin & ddiastOriginGenerationMask
				slot := uint32(origin >> ddiastOriginSlotShift & 63)
				if value, ok := ddiastStoreSnapshot(slot, generation, p, length); ok {
					snapshot, snapshotKnown = value, uint32(length)
				}
			}
			known = snapshotKnown
			snapshotForWrite = snapshot
		} else if kind == 2 {
			snapshotForWrite = ^uint32(0)
		}
		ctx := ddiastSetWork{work: work, start: uint32(offset), end: uint32(offset + n), extent: uint32(span.elemsize),
			kind: kind, origin: origin, snapshot: snapshotForWrite, known: known, complete: true}
		if !ddiastPrepareSet(chain, &ctx) {
			ddiastPoisonAndRetire(span, index, processor, knobs)
			break
		}
		conflict = conflict || ctx.conflict
		next, ok := ddiastBuildWriteChain(work, ctx.count, kind, processor, knobs)
		if !ok {
			ddiastCountDrop(processor)
			if conflict {
				ddiastPoisonAndRetire(span, index, processor, knobs)
			}
			break
		}
		fail := false
		if knobs&ddiastKnobSetFailures != 0 {
			fail = ddiastKnobFailSet(uint32(attempt))
		}
		if !fail && ddiastPublishEntry(span, index, old, next, processor, knobs) {
			owner := origin & (1<<46 - 1)
			// The origin 0 is the label of a request value that has no source record. Each other origin
			// with no owner is a label that a hook sets for a moment: it is not a value of a request.
			if origin == 0 {
				owner = ddiastGoroutineOwner()
			}
			ddiastCountFirstTaint(old, next, owner)
			result = 2
			if ctx.complete {
				result = 1
			}
			break
		}
		if ddiastRecordEntry(next) {
			ddiastRetireWriter(processor, next, ddiastRetireRecord, knobs)
		}
		if attempt == 3 && conflict {
			ddiastPoisonAndRetire(span, index, processor, knobs)
		}
	}
	ddiastLeave(mp, processor)
	KeepAlive(p)
	return result
}

const ddiastSensitive = uint64(1 << 54)

type ddiastCopyWork struct {
	destination [65]ddiastRange
	source      [65]ddiastRange
	input       [65]ddiastRange
	output      [65]ddiastRange
	cache       [65]ddiastRange
}

//go:nosplit
func ddiastCopyUnknown(item ddiastRange) ddiastRange {
	item.origin &= ddiastSensitive
	item.marks = 0
	item.flags &= ddiastFlagExposedPath
	item.snapshot = ^uint32(0)
	return item
}

//go:nosplit
func ddiastCopyAppend(work *[64]ddiastRange, count uint32, item ddiastRange, kind uint8, extent uint32) (uint32, bool) {
	count, ok := ddiastAppendWriteRange(work, count, item, kind, extent)
	if !ok && count == 64 {
		last := &work[63]
		last.origin = ddiastSensitive
		last.flags = ddiastFlagExposedPath
	}
	return count, ok
}

//go:nosplit
func ddiastCopyLoad(entry, extent uint32, work *[64]ddiastRange) (uint32, uint8, bool) {
	var count uint32
	var lastEnd uint64
	var kind uint8
	for records := 0; records < 16 && entry != 0; records++ {
		if !ddiastRecordEntry(entry) || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-2 {
			return 0, 0, false
		}
		address := ddiastSlabAddress(entry)
		if address == 0 {
			return 0, 0, false
		}
		record := (*ddiastRecord)(ddheapunsafe.Pointer(address))
		if record.count == 0 || record.count > 4 || record.kind > 2 || (records != 0 && record.kind != kind) {
			return 0, 0, false
		}
		kind = record.kind
		for i := uint8(0); i < record.count; i++ {
			item := record.ranges[i]
			end := uint64(item.offset) + uint64(item.length)
			if item.length == 0 || uint64(item.offset) < lastEnd || end > uint64(extent) || count >= 64 {
				return 0, 0, false
			}
			lastEnd = end
			work[count] = item
			count++
		}
		entry = record.next.Load()
	}
	return count, kind, entry == 0
}

//go:nosplit
func ddiastCopySource(input *[64]ddiastRange, inputs uint32, kind uint8, offset, length uint32, dst ddheapunsafe.Pointer, work *[64]ddiastRange, budget *uint64, knobs uint32) uint32 {
	var count uint32
	for i := uint32(0); i < inputs && i < uint32(len(input)); i++ {
		item := input[i]
		end := uint64(item.offset) + uint64(item.length)
		if end <= uint64(offset) || uint64(item.offset) >= uint64(offset)+uint64(length) {
			continue
		}
		lo := item.offset
		if lo < offset {
			lo = offset
		}
		hi := uint32(end)
		if uint64(hi) > uint64(offset)+uint64(length) {
			hi = offset + length
		}
		item = ddiastSetPiece(item, lo, hi)
		item.offset = lo - offset
		if kind == 2 {
			item.flags |= ddiastFlagExposedPath
		}
		if item.origin&ddiastOriginGenerationMask == 0 || item.flags&ddiastFlagConflict != 0 {
			item = ddiastCopyUnknown(item)
		} else if kind == 2 && knobs&ddiastKnobNoSnapshots == 0 {
			checked := uint64(item.length)
			if checked > *budget {
				checked = *budget
			}
			*budget -= checked
			snapshot := ddiastSnapshotAddress(&item, 0, checked)
			if checked == 0 || snapshot == 0 || !ddiastSnapshotEqual(uintptr(dst)+uintptr(item.offset), snapshot, checked) {
				item = ddiastCopyUnknown(item)
			}
			if checked != 0 && checked < uint64(item.length) {
				tail := ddiastCopyUnknown(item)
				tail.offset += uint32(checked)
				tail.length -= uint32(checked)
				item.length = uint32(checked)
				var ok bool
				count, ok = ddiastCopyAppend(work, count, item, 2, length)
				if !ok {
					return count
				}
				count, ok = ddiastCopyAppend(work, count, tail, 2, length)
				if !ok {
					return count
				}
				continue
			}
		} else if kind == 2 || (knobs&ddiastKnobNoSnapshots != 0 && item.flags&ddiastFlagExposedPath != 0) {
			item = ddiastCopyUnknown(item)
		} else {
			item.snapshot = ^uint32(0)
		}
		var ok bool
		count, ok = ddiastCopyAppend(work, count, item, 2, length)
		if !ok {
			return count
		}
	}
	return count
}

//go:nosplit
func ddiastCopyUsable(self uint64) bool {
	generation := self & ddiastOriginGenerationMask
	slot := uint32(self >> ddiastOriginSlotShift & 63)
	if self == 0 || self>>46 != 0 || !ddiastOwnerLive(slot, generation) {
		return false
	}
	descriptor := ddiastSnapshotAreas[slot].Load()
	return descriptor != ddiastSnapshotBusy && descriptor>>24 == generation && uint32(descriptor&ddiastSnapshotEntryMask) != 0
}

//go:nosplit
func ddiastCopyExpose(item ddiastRange, address uintptr, self uint64, usable bool, budget *uint64, knobs uint32, cache *[64]ddiastRange) (ddiastRange, ddiastRange) {
	if item.origin&ddiastOriginGenerationMask == 0 || item.flags&ddiastFlagConflict != 0 {
		return ddiastCopyUnknown(item), ddiastRange{}
	}
	if knobs&ddiastKnobNoSnapshots != 0 {
		item.snapshot = ^uint32(0)
		return item, ddiastRange{}
	}
	if !usable || item.origin&(1<<46-1) != self {
		return ddiastCopyUnknown(item), ddiastRange{}
	}
	if item.snapshot != ^uint32(0) {
		return item, ddiastRange{}
	}
	known := uint64(item.length)
	if known > *budget {
		known = *budget
	}
	*budget -= known
	if known == 0 {
		return ddiastCopyUnknown(item), ddiastRange{}
	}
	// A retry can reuse a snapshot only if the same address still has the same bytes.
	// Cache entries use origin for the address and length for the stored byte count.
	var empty, cached *ddiastRange
	for i := 0; i < len(cache); i++ {
		entry := &cache[i]
		if entry.length == 0 {
			if empty == nil {
				empty = entry
			}
		} else if entry.origin == uint64(address) && uint64(entry.length) == known {
			cached = entry
			break
		}
	}
	if cached != nil {
		item.snapshot = cached.snapshot
		snapshot := ddiastSnapshotAddress(&item, 0, known)
		if snapshot == 0 || !ddiastSnapshotEqual(address, snapshot, known) {
			return ddiastCopyUnknown(item), ddiastRange{}
		}
	} else {
		if empty == nil {
			return ddiastCopyUnknown(item), ddiastRange{}
		}
		slot := uint32(self >> ddiastOriginSlotShift & 63)
		generation := self & ddiastOriginGenerationMask
		snapshot, ok := ddiastStoreSnapshot(slot, generation, ddheapunsafe.Pointer(address), uintptr(known))
		if !ok {
			return ddiastCopyUnknown(item), ddiastRange{}
		}
		empty.origin, empty.length, empty.snapshot = uint64(address), uint32(known), snapshot
		item.snapshot = snapshot
	}
	if known == uint64(item.length) {
		return item, ddiastRange{}
	}
	tail := ddiastCopyUnknown(item)
	tail.offset += uint32(known)
	tail.length -= uint32(known)
	item.length = uint32(known)
	return item, tail
}

type ddiastCopyContext struct {
	out         *[64]ddiastRange
	source      *[64]ddiastRange
	count       uint32
	sources     uint32
	start       uint32
	end         uint32
	extent      uint32
	kind        uint8
	wasKind     uint8
	base        uintptr
	self        uint64
	budget      *uint64
	cache       *[64]ddiastRange
	knobs       uint32
	usable      bool
	sourceReady bool
	collapsed   bool
}

//go:nosplit
func ddiastCopyPut(ctx *ddiastCopyContext, item ddiastRange, expose bool) {
	if ctx.collapsed || item.length == 0 {
		return
	}
	var tail ddiastRange
	if expose {
		if ctx.wasKind == 1 && ctx.kind == 2 && (item.offset < ctx.start || item.offset >= ctx.end) {
			item.flags |= ddiastFlagExposedPath
			item.snapshot = ^uint32(0)
			if item.flags&ddiastFlagConflict == 0 {
				item, tail = ddiastCopyExpose(item, ctx.base+uintptr(item.offset), ctx.self, ctx.usable, ctx.budget, ctx.knobs, ctx.cache)
			}
		} else {
			item, tail = ddiastCopyExpose(item, ctx.base+uintptr(item.offset), ctx.self, ctx.usable, ctx.budget, ctx.knobs, ctx.cache)
		}
	}
	var ok bool
	ctx.count, ok = ddiastCopyAppend(ctx.out, ctx.count, item, ctx.kind, ctx.extent)
	if ok && tail.length != 0 {
		ctx.count, ok = ddiastCopyAppend(ctx.out, ctx.count, tail, ctx.kind, ctx.extent)
	}
	if !ok {
		ctx.collapsed = true
	}
}

//go:nosplit
func ddiastCopyInsert(ctx *ddiastCopyContext) {
	for i := uint32(0); i < ctx.sources && !ctx.collapsed; i++ {
		item := ctx.source[i]
		item.offset += ctx.start
		ddiastCopyPut(ctx, item, ctx.kind == 2 && !ctx.sourceReady)
	}
}

func ddiastCopyPrepare(input *[64]ddiastRange, inputs uint32, ctx *ddiastCopyContext) {
	inserted := false
	for i := uint32(0); i < inputs; i++ {
		item := input[i]
		end := uint64(item.offset) + uint64(item.length)
		expose := ctx.wasKind == 1 && ctx.kind == 2
		if end <= uint64(ctx.start) {
			ddiastCopyPut(ctx, item, expose)
			continue
		}
		if item.offset < ctx.start {
			ddiastCopyPut(ctx, ddiastSetPiece(item, item.offset, ctx.start), expose)
		}
		if !inserted {
			ddiastCopyInsert(ctx)
			inserted = true
		}
		if item.offset >= ctx.end {
			ddiastCopyPut(ctx, item, expose)
		} else if end > uint64(ctx.end) {
			ddiastCopyPut(ctx, ddiastSetPiece(item, ctx.end, uint32(end)), expose)
		}
	}
	if !inserted {
		ddiastCopyInsert(ctx)
	}
}

//go:nosplit
func ddiastCopySame(old uint32, oldKind, kind uint8, input *[64]ddiastRange, inputs uint32, output *[64]ddiastRange, outputs uint32) bool {
	if old == 0 {
		return outputs == 0
	}
	if old == ddiastEntryPrivate {
		return kind == 1 && outputs == 0
	}
	if oldKind != kind || inputs != outputs {
		return false
	}
	for i := uint32(0); i < inputs; i++ {
		if input[i] != output[i] {
			return false
		}
	}
	return true
}

//go:linkname ddiastCopy github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenCopy
//go:nosplit
func ddiastCopy(dst, src ddheapunsafe.Pointer, n uintptr, requestedKind uint8, self uint64, scratch ddheapunsafe.Pointer) bool {
	if ddiastHeapGate.Load() != 1 || requestedKind > 2 {
		return false
	}
	knobs := ddiastTestKnobs.Load()
	span, offset, index := ddiastClassify(dst, n)
	if span == nil {
		return false
	}
	sourceSpan, sourceOffset, sourceIndex := ddiastClassify(src, n)
	if sourceSpan == nil && src != nil {
		if s := spanOfHeap(uintptr(src)); s != nil && !s.isUserArenaChunk {
			return false
		}
	}
	mp, processor := ddiastEnterWriter(knobs)
	if mp == nil {
		ddiastPoisonNoProcessor(span, index, knobs)
		KeepAlive(dst)
		KeepAlive(src)
		return false
	}
	work := (*ddiastCopyWork)(scratch)
	destination := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.destination[0]))
	source := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.source[0]))
	input := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.input[0]))
	output := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.output[0]))
	usable := ddiastCopyUsable(self)
	var result bool
	for attempt := 0; attempt < 4; attempt++ {
		budget := ddiastSnapshotSize
		old := ddiastReadEntry(span, index)
		if old == ddiastEntryPoison {
			break
		}
		kind, oldKind := requestedKind, requestedKind
		var oldCount uint32
		if old == 0 {
			if kind == 1 {
				kind = 2
			}
			oldKind = kind
		} else if old == ddiastEntryPrivate {
			oldKind = 1
			if kind != 2 {
				kind = 1
			}
		} else {
			var ok bool
			oldCount, oldKind, ok = ddiastCopyLoad(old, uint32(span.elemsize), destination)
			if !ok {
				ddiastPoisonAndRetire(span, index, processor, knobs)
				break
			}
			kind = oldKind
			if oldKind == 1 && requestedKind == 2 {
				kind = 2
			}
		}
		var sources uint32
		if sourceSpan != nil {
			var sourceEntry, inputCount uint32
			var inputKind uint8
			sourceInput := input
			ok := true
			if sourceSpan == span && sourceIndex == index {
				sourceEntry, inputCount, inputKind, sourceInput = old, oldCount, oldKind, destination
			} else {
				sourceEntry = ddiastReadEntry(sourceSpan, sourceIndex)
				if ddiastRecordEntry(sourceEntry) {
					inputCount, inputKind, ok = ddiastCopyLoad(sourceEntry, uint32(sourceSpan.elemsize), input)
				}
			}
			if sourceEntry == ddiastEntryPoison || !ok {
				source[0] = ddiastRange{length: uint32(n), origin: ddiastSensitive, flags: ddiastFlagExposedPath, snapshot: ^uint32(0)}
				sources = 1
			} else if inputCount != 0 {
				sources = ddiastCopySource(sourceInput, inputCount, inputKind, uint32(sourceOffset), uint32(n), dst, source, &budget, knobs)
			}
		}
		ctx := ddiastCopyContext{out: output, source: source, sources: sources, start: uint32(offset), end: uint32(offset + n),
			extent: uint32(span.elemsize), kind: kind, wasKind: oldKind, base: uintptr(dst) - offset, self: self, budget: &budget, cache: (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.cache[0])), knobs: knobs, usable: usable}
		ddiastCopyPrepare(destination, oldCount, &ctx)
		if knobs&ddiastKnobPausePublish != 0 {
			ddiastKnobWaitPublish()
		}
		fail := false
		if knobs&ddiastKnobCopyFailures != 0 {
			fail = ddiastKnobFailCopy(uint32(attempt))
		}
		if ddiastCopySame(old, oldKind, kind, destination, oldCount, output, ctx.count) {
			if !fail && ddiastCompareEntry(span, index, old, old) {
				result = true
				break
			}
			if attempt == 3 {
				ddiastPoisonAndRetire(span, index, processor, knobs)
			}
			continue
		}
		next, ok := ddiastBuildWriteChain(output, ctx.count, kind, processor, knobs)
		if !ok {
			ddiastCountDrop(processor)
			ddiastPoisonAndRetire(span, index, processor, knobs)
			break
		}
		if ctx.count == 0 && kind == 1 {
			next = ddiastEntryPrivate
		}
		if !fail && ddiastPublishEntry(span, index, old, next, processor, knobs) {
			ddiastCountFirstTaint(old, next, self)
			result = true
			break
		}
		if ddiastRecordEntry(next) {
			ddiastRetireWriter(processor, next, ddiastRetireRecord, knobs)
		}
		if attempt == 3 {
			ddiastPoisonAndRetire(span, index, processor, knobs)
		}
	}
	ddiastLeave(mp, processor)
	KeepAlive(dst)
	KeepAlive(src)
	return result
}

type ddiastRangeLog struct {
	ranges [64]ddiastRange
	kinds  [64]uint8
	count  uint32
	_      uint32
	// full is 0, or 1 plus the output offset from which the log stopped recording.
	full uint64
}

type ddiastApplyWork struct {
	destination [65]ddiastRange
	source      [65]ddiastRange
	input       [65]ddiastRange
	pieces      [65]ddiastRange
	output      [65]ddiastRange
	cache       [65]ddiastRange
}

var (
	_ [1616 - ddheapunsafe.Sizeof(ddiastRangeLog{})]byte
	_ [ddheapunsafe.Sizeof(ddiastRangeLog{}) - 1616]byte
	_ [1536 - ddheapunsafe.Offsetof(ddiastRangeLog{}.kinds)]byte
	_ [ddheapunsafe.Offsetof(ddiastRangeLog{}.kinds) - 1536]byte
	_ [1600 - ddheapunsafe.Offsetof(ddiastRangeLog{}.count)]byte
	_ [ddheapunsafe.Offsetof(ddiastRangeLog{}.count) - 1600]byte
	_ [1608 - ddheapunsafe.Offsetof(ddiastRangeLog{}.full)]byte
	_ [ddheapunsafe.Offsetof(ddiastRangeLog{}.full) - 1608]byte
)

const ddiastLogLimit = uint64(^uint32(0))

//go:nosplit
func ddiastLogStop(log *ddiastRangeLog, from uint64) {
	if log.full != 0 {
		return
	}
	if from > ddiastLogLimit {
		from = ddiastLogLimit
	}
	log.full = from + 1
}

//go:nosplit
func ddiastLogAppend(log *ddiastRangeLog, item ddiastRange, kind uint8) bool {
	if log.full != 0 || log.count > uint32(len(log.ranges)) {
		ddiastLogStop(log, 0)
		return false
	}
	if item.length == 0 {
		return true
	}
	if log.count != 0 {
		previous := &log.ranges[log.count-1]
		end := uint64(previous.offset) + uint64(previous.length)
		contiguousSnapshot := uint64(previous.snapshot)+uint64(previous.length) == uint64(item.snapshot) ||
			(previous.snapshot == ^uint32(0) && item.snapshot == ^uint32(0))
		if uint64(item.offset) == end && log.kinds[log.count-1] == kind && previous.origin == item.origin &&
			previous.marks == item.marks && previous.flags == item.flags &&
			(kind != 2 || previous.origin&ddiastOriginGenerationMask == 0 || contiguousSnapshot) {
			previous.length += item.length
			return true
		}
		if uint64(item.offset) < end || log.count == uint32(len(log.ranges)) {
			log.count--
			ddiastLogStop(log, uint64(previous.offset))
			return false
		}
	}
	log.ranges[log.count] = item
	log.kinds[log.count] = kind
	log.count++
	return true
}

func ddiastRecordSlow(log *ddiastRangeLog, span *mspan, offset, index, n, at uint32, work *[64]ddiastRange) {
	mp, processor := ddiastEnter()
	entry := ddiastReadEntry(span, index)
	if entry == 0 || entry == ddiastEntryPrivate {
		if mp != nil {
			ddiastLeave(mp, processor)
		}
		return
	}
	unknown := ddiastRange{offset: at, length: n, origin: ddiastSensitive, flags: ddiastFlagExposedPath, snapshot: ^uint32(0)}
	if mp == nil {
		ddiastLogAppend(log, unknown, 2)
		return
	}
	count, kind, ok := uint32(0), uint8(0), false
	if entry != ddiastEntryPoison {
		count, kind, ok = ddiastCopyLoad(entry, uint32(span.elemsize), work)
	}
	if !ok {
		ddiastLogAppend(log, unknown, 2)
	}
	for i := uint32(0); ok && i < count; i++ {
		item := work[i]
		end := uint64(item.offset) + uint64(item.length)
		if end <= uint64(offset) || uint64(item.offset) >= uint64(offset)+uint64(n) {
			continue
		}
		lo := item.offset
		if lo < offset {
			lo = offset
		}
		hi := uint32(end)
		if end > uint64(offset)+uint64(n) {
			hi = offset + n
		}
		item = ddiastSetPiece(item, lo, hi)
		item.offset = at + lo - offset
		ok = ddiastLogAppend(log, item, kind)
	}
	ddiastLeave(mp, processor)
}

// ddiastRecordRanges must not read the bytes of p: the application can write them at the same time.
//
//go:linkname ddiastRecordRanges github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenRecordRanges
//go:nosplit
func ddiastRecordRanges(log, p ddheapunsafe.Pointer, n uintptr, at uint64, scratch ddheapunsafe.Pointer) {
	if ddiastHeapGate.Load() != 1 || log == nil || n == 0 {
		return
	}
	ranges := (*ddiastRangeLog)(log)
	if ranges.full != 0 {
		return
	}
	if at > ddiastLogLimit || uint64(n) > ddiastLogLimit-at {
		ddiastLogStop(ranges, at)
		return
	}
	span, offset, index := ddiastClassify(p, n)
	if span != nil {
		ddiastRecordSlow(ranges, span, uint32(offset), index, uint32(n), uint32(at), (*[64]ddiastRange)(scratch))
	}
	KeepAlive(p)
}

func ddiastApplySources(log *ddiastRangeLog, n uint32, dst ddheapunsafe.Pointer, work *ddiastApplyWork, budget *uint64, knobs uint32) uint32 {
	source := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.source[0]))
	input := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.input[0]))
	pieces := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.pieces[0]))
	var count uint32
	ok := true
	for i := uint32(0); ok && i < log.count && i < uint32(len(log.ranges)); i++ {
		item := log.ranges[i]
		if item.offset >= n {
			break
		}
		if uint64(item.offset)+uint64(item.length) > uint64(n) {
			item = ddiastSetPiece(item, item.offset, n)
		}
		input[0] = item
		produced := ddiastCopySource(input, 1, log.kinds[i], item.offset, item.length, ddheapunsafe.Add(dst, uintptr(item.offset)), pieces, budget, knobs)
		for j := uint32(0); ok && j < produced; j++ {
			piece := pieces[j]
			piece.offset += item.offset
			count, ok = ddiastCopyAppend(source, count, piece, 2, n)
		}
	}
	if ok && log.full != 0 && log.full-1 < uint64(n) {
		from := uint32(log.full - 1)
		count, _ = ddiastCopyAppend(source, count, ddiastRange{offset: from, length: n - from, origin: ddiastSensitive, flags: ddiastFlagExposedPath, snapshot: ^uint32(0)}, 2, n)
	}
	return count
}

func ddiastApplySlow(log *ddiastRangeLog, dst ddheapunsafe.Pointer, n uintptr, requestedKind uint8, self uint64, work *ddiastApplyWork, span *mspan, offset uintptr, index, knobs uint32) bool {
	mp, processor := ddiastEnterWriter(knobs)
	if mp == nil {
		ddiastPoisonNoProcessor(span, index, knobs)
		KeepAlive(dst)
		return false
	}
	destination := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.destination[0]))
	source := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.source[0]))
	output := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.output[0]))
	usable := ddiastCopyUsable(self)
	var result bool
	for attempt := 0; attempt < 4; attempt++ {
		budget := ddiastSnapshotSize
		old := ddiastReadEntry(span, index)
		if old == ddiastEntryPoison {
			break
		}
		kind, oldKind := requestedKind, requestedKind
		var oldCount uint32
		if old == 0 {
			if kind == 1 {
				kind = 2
			}
			oldKind = kind
		} else if old == ddiastEntryPrivate {
			oldKind = 1
			if kind != 2 {
				kind = 1
			}
		} else {
			var ok bool
			oldCount, oldKind, ok = ddiastCopyLoad(old, uint32(span.elemsize), destination)
			if !ok {
				ddiastPoisonAndRetire(span, index, processor, knobs)
				break
			}
			kind = oldKind
			if oldKind == 1 && requestedKind == 2 {
				kind = 2
			}
		}
		sources := ddiastApplySources(log, uint32(n), dst, work, &budget, knobs)
		ctx := ddiastCopyContext{out: output, source: source, sources: sources, start: uint32(offset), end: uint32(offset + n),
			extent: uint32(span.elemsize), kind: kind, wasKind: oldKind, base: uintptr(dst) - offset, self: self, budget: &budget, cache: (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.cache[0])), knobs: knobs, usable: usable}
		ddiastCopyPrepare(destination, oldCount, &ctx)
		fail := false
		if knobs&ddiastKnobCopyFailures != 0 {
			fail = ddiastKnobFailCopy(uint32(attempt))
		}
		if ddiastCopySame(old, oldKind, kind, destination, oldCount, output, ctx.count) {
			if !fail && ddiastCompareEntry(span, index, old, old) {
				result = true
				break
			}
			if attempt == 3 {
				ddiastPoisonAndRetire(span, index, processor, knobs)
			}
			continue
		}
		next, ok := ddiastBuildWriteChain(output, ctx.count, kind, processor, knobs)
		if !ok {
			ddiastCountDrop(processor)
			ddiastPoisonAndRetire(span, index, processor, knobs)
			break
		}
		if ctx.count == 0 && kind == 1 {
			next = ddiastEntryPrivate
		}
		if !fail && ddiastPublishEntry(span, index, old, next, processor, knobs) {
			ddiastCountFirstTaint(old, next, self)
			result = true
			break
		}
		if ddiastRecordEntry(next) {
			ddiastRetireWriter(processor, next, ddiastRetireRecord, knobs)
		}
		if attempt == 3 {
			ddiastPoisonAndRetire(span, index, processor, knobs)
		}
	}
	ddiastLeave(mp, processor)
	KeepAlive(dst)
	return result
}

//go:linkname ddiastApplyRanges github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenApplyRanges
//go:nosplit
func ddiastApplyRanges(log, dst ddheapunsafe.Pointer, n uintptr, requestedKind uint8, self uint64, scratch ddheapunsafe.Pointer) bool {
	if ddiastHeapGate.Load() != 1 || requestedKind > 2 || log == nil || uint64(n) > ddiastLogLimit {
		return false
	}
	if n == 0 {
		return true
	}
	knobs := ddiastTestKnobs.Load()
	span, offset, index := ddiastClassify(dst, n)
	if span == nil {
		return false
	}
	return ddiastApplySlow((*ddiastRangeLog)(log), dst, n, requestedKind, self, (*ddiastApplyWork)(scratch), span, offset, index, knobs)
}

type ddiastMapInput struct {
	p ddheapunsafe.Pointer
	n uintptr
}

type ddiastMapSegment struct {
	dstOff, dstLen uint32
	srcOff, srcLen uint32
	src            uint8
	flags          uint8
}

var (
	_ [2*ddheapunsafe.Sizeof(uintptr(0)) - ddheapunsafe.Sizeof(ddiastMapInput{})]byte
	_ [ddheapunsafe.Sizeof(ddiastMapInput{}) - 2*ddheapunsafe.Sizeof(uintptr(0))]byte
	_ [ddheapunsafe.Sizeof(uintptr(0)) - ddheapunsafe.Offsetof(ddiastMapInput{}.n)]byte
	_ [ddheapunsafe.Offsetof(ddiastMapInput{}.n) - ddheapunsafe.Sizeof(uintptr(0))]byte
	_ [20 - ddheapunsafe.Sizeof(ddiastMapSegment{})]byte
	_ [ddheapunsafe.Sizeof(ddiastMapSegment{}) - 20]byte
	_ [4 - ddheapunsafe.Offsetof(ddiastMapSegment{}.dstLen)]byte
	_ [ddheapunsafe.Offsetof(ddiastMapSegment{}.dstLen) - 4]byte
	_ [8 - ddheapunsafe.Offsetof(ddiastMapSegment{}.srcOff)]byte
	_ [ddheapunsafe.Offsetof(ddiastMapSegment{}.srcOff) - 8]byte
	_ [12 - ddheapunsafe.Offsetof(ddiastMapSegment{}.srcLen)]byte
	_ [ddheapunsafe.Offsetof(ddiastMapSegment{}.srcLen) - 12]byte
	_ [16 - ddheapunsafe.Offsetof(ddiastMapSegment{}.src)]byte
	_ [ddheapunsafe.Offsetof(ddiastMapSegment{}.src) - 16]byte
	_ [17 - ddheapunsafe.Offsetof(ddiastMapSegment{}.flags)]byte
	_ [ddheapunsafe.Offsetof(ddiastMapSegment{}.flags) - 17]byte
)

type ddiastMapSource struct {
	span   *mspan
	index  uint32
	offset uint32
	count  uint32
	kind   uint8
	bad    bool
	items  *[64]ddiastRange
}

type ddiastMapWork struct {
	inputs      [4][65]ddiastRange
	destination [65]ddiastRange
	segment     [65]ddiastRange
	mapped      [65]ddiastRange
	output      [65]ddiastRange
	cache       [65]ddiastRange
}

func ddiastMapInputs(srcs []ddiastMapInput, sources *[4]ddiastMapSource, work *ddiastMapWork) {
	for i := range srcs {
		source := &sources[i]
		source.items = (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.inputs[i][0]))
		if srcs[i].n == 0 {
			continue
		}
		span, offset, index := ddiastClassify(srcs[i].p, srcs[i].n)
		if span == nil {
			if srcs[i].p != nil {
				s := spanOfHeap(uintptr(srcs[i].p))
				source.bad = s != nil && !s.isUserArenaChunk
			}
			continue
		}
		source.span, source.offset, source.index = span, uint32(offset), index
		for j := 0; j < i; j++ {
			if sources[j].span == span && sources[j].index == index {
				source.items, source.count, source.kind, source.bad = sources[j].items, sources[j].count, sources[j].kind, sources[j].bad
				break
			}
		}
		if source.items != (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.inputs[i][0])) {
			continue
		}
		entry := ddiastReadEntry(span, index)
		if entry == ddiastEntryPoison {
			source.bad = true
		} else if ddiastRecordEntry(entry) {
			var ok bool
			source.count, source.kind, ok = ddiastCopyLoad(entry, uint32(span.elemsize), source.items)
			source.bad = !ok
		}
	}
}

//go:nosplit
func ddiastMapValid(seg ddiastMapSegment, next uint32, dstLen uintptr, srcs []ddiastMapInput) bool {
	if seg.dstOff != next || uint64(seg.dstOff)+uint64(seg.dstLen) > uint64(dstLen) || int(seg.src) >= len(srcs) ||
		uint64(seg.srcOff)+uint64(seg.srcLen) > uint64(srcs[seg.src].n) || seg.flags&^uint8(7) != 0 ||
		seg.flags&1 != 0 && (seg.flags != 1 || seg.srcLen != seg.dstLen) ||
		seg.flags&4 != 0 && seg.flags&2 == 0 || seg.flags&2 != 0 && seg.flags&1 != 0 {
		return false
	}
	return true
}

//go:nosplit
func ddiastMapScanCost(source *ddiastMapSource, seg ddiastMapSegment, knobs uint32) uint64 {
	if source.kind != 2 || knobs&ddiastKnobNoSnapshots != 0 || source.bad {
		return 0
	}
	start := uint64(source.offset) + uint64(seg.srcOff)
	end := start + uint64(seg.srcLen)
	var cost uint64
	for i := uint32(0); i < source.count; i++ {
		item := source.items[i]
		if item.origin&ddiastOriginGenerationMask == 0 || item.flags&ddiastFlagConflict != 0 {
			continue
		}
		lo, hi := uint64(item.offset), uint64(item.offset)+uint64(item.length)
		if lo < start {
			lo = start
		}
		if hi > end {
			hi = end
		}
		if hi > lo {
			cost += hi - lo
		}
	}
	return cost
}

//go:nosplit
func ddiastMapSnapshotCost(item ddiastRange, self uint64, usable bool, kind uint8, knobs uint32) uint64 {
	if kind != 2 || !usable || knobs&ddiastKnobNoSnapshots != 0 || item.origin&ddiastOriginGenerationMask == 0 ||
		item.flags&ddiastFlagConflict != 0 || item.origin&(1<<46-1) != self || item.snapshot != ^uint32(0) {
		return 0
	}
	return uint64(item.length)
}

//go:nosplit
func ddiastMapContributor(segment *[64]ddiastRange, pieces uint32, seg ddiastMapSegment) ddiastRange {
	first := segment[0]
	owner := first.origin & (1<<46 - 1)
	origin := first.origin
	flags := first.flags & ddiastFlagExposedPath
	unknown := owner&ddiastOriginGenerationMask == 0
	for j := uint32(1); j < pieces; j++ {
		item := segment[j]
		origin |= item.origin & ddiastSensitive
		flags |= item.flags & ddiastFlagExposedPath
		if item.origin&ddiastOriginGenerationMask == 0 || item.origin&(1<<46-1) != owner {
			unknown = true
		}
	}
	if unknown {
		origin &= ddiastSensitive
	}
	return ddiastRange{offset: seg.dstOff, length: seg.dstLen, origin: origin, flags: flags, snapshot: ^uint32(0)}
}

func ddiastMapSegments(dst ddheapunsafe.Pointer, dstLen uintptr, srcs []ddiastMapInput, segs []ddiastMapSegment, sources *[4]ddiastMapSource, work *ddiastMapWork, budget *uint64, kind uint8, self uint64, usable bool, knobs uint32) uint32 {
	mapped := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.mapped[0]))
	segment := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.segment[0]))
	ctx := ddiastCopyContext{out: mapped, extent: uint32(dstLen), kind: kind, wasKind: kind, base: uintptr(dst), self: self, budget: budget, cache: (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.cache[0])), knobs: knobs, usable: usable}
	var next uint32
	if len(srcs) <= 4 {
		for i, seg := range segs {
			if i >= 1024 || *budget == 0 || !ddiastMapValid(seg, next, dstLen, srcs) {
				break
			}
			var pieces uint32
			if seg.flags&2 != 0 {
				origin := uint64(0)
				if seg.flags&4 != 0 {
					origin = ddiastSensitive
				}
				segment[0] = ddiastRange{offset: seg.dstOff, length: seg.dstLen, origin: origin, snapshot: ^uint32(0)}
				pieces = 1
			} else if seg.srcLen != 0 {
				source := &sources[seg.src]
				if ddiastMapScanCost(source, seg, knobs) > *budget {
					break
				}
				if source.bad {
					segment[0] = ddiastRange{length: seg.srcLen, origin: ddiastSensitive, flags: ddiastFlagExposedPath, snapshot: ^uint32(0)}
					pieces = 1
				} else if source.count != 0 {
					address := ddheapunsafe.Add(srcs[seg.src].p, uintptr(seg.srcOff))
					pieces = ddiastCopySource(source.items, source.count, source.kind, source.offset+seg.srcOff, seg.srcLen, address, segment, budget, knobs)
				}
				if pieces != 0 && seg.flags&1 == 0 {
					segment[0] = ddiastMapContributor(segment, pieces, seg)
					pieces = 1
				} else if seg.flags&1 != 0 {
					for j := uint32(0); j < pieces; j++ {
						segment[j].offset += seg.dstOff
					}
				}
			}
			var cost uint64
			for j := uint32(0); j < pieces; j++ {
				cost += ddiastMapSnapshotCost(segment[j], self, usable, kind, knobs)
			}
			if cost > *budget {
				break
			}
			for j := uint32(0); j < pieces; j++ {
				ddiastCopyPut(&ctx, segment[j], kind == 2)
				if ctx.collapsed {
					break
				}
			}
			if ctx.collapsed {
				break
			}
			next = seg.dstOff + seg.dstLen
		}
	}
	if !ctx.collapsed && uintptr(next) < dstLen {
		ddiastCopyPut(&ctx, ddiastRange{offset: next, length: uint32(dstLen) - next, origin: ddiastSensitive, snapshot: ^uint32(0)}, false)
	}
	return ctx.count
}

//go:linkname ddiastMap github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenMap
//go:nosplit
func ddiastMap(dst ddheapunsafe.Pointer, dstLen uintptr, srcs []ddiastMapInput, segs []ddiastMapSegment, requestedKind uint8, self uint64, scratch ddheapunsafe.Pointer) bool {
	if dstLen == 0 {
		return true
	}
	if ddiastHeapGate.Load() != 1 || requestedKind > 2 {
		return false
	}
	knobs := ddiastTestKnobs.Load()
	span, offset, index := ddiastClassify(dst, dstLen)
	if span == nil {
		return false
	}
	return ddiastMapSlow(dst, dstLen, srcs, segs, requestedKind, self, scratch, span, offset, index, knobs)
}

func ddiastMapSlow(dst ddheapunsafe.Pointer, dstLen uintptr, srcs []ddiastMapInput, segs []ddiastMapSegment, requestedKind uint8, self uint64, scratch ddheapunsafe.Pointer, span *mspan, offset uintptr, index, knobs uint32) bool {
	mp, processor := ddiastEnterWriter(knobs)
	if mp == nil {
		ddiastPoisonNoProcessor(span, index, knobs)
		KeepAlive(dst)
		return false
	}
	work := (*ddiastMapWork)(scratch)
	var sources [4]ddiastMapSource
	if len(srcs) <= 4 {
		ddiastMapInputs(srcs, &sources, work)
	}
	result := ddiastMapPublish(dst, dstLen, srcs, segs, requestedKind, self, work, &sources, span, offset, index, knobs, processor)
	ddiastLeave(mp, processor)
	KeepAlive(dst)
	KeepAlive(srcs)
	return result
}

func ddiastMapPublish(dst ddheapunsafe.Pointer, dstLen uintptr, srcs []ddiastMapInput, segs []ddiastMapSegment, requestedKind uint8, self uint64, work *ddiastMapWork, sources *[4]ddiastMapSource, span *mspan, offset uintptr, index, knobs, processor uint32) bool {
	destination := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.destination[0]))
	mapped := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.mapped[0]))
	output := (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.output[0]))
	usable := ddiastCopyUsable(self)
	var result bool
	for attempt := 0; attempt < 4; attempt++ {
		budget := ddiastSnapshotSize
		old := ddiastReadEntry(span, index)
		if old == ddiastEntryPoison {
			break
		}
		kind, oldKind := requestedKind, requestedKind
		var oldCount uint32
		if old == 0 {
			if kind == 1 {
				kind = 2
			}
			oldKind = kind
		} else if old == ddiastEntryPrivate {
			oldKind = 1
			if kind != 2 {
				kind = 1
			}
		} else {
			var ok bool
			oldCount, oldKind, ok = ddiastCopyLoad(old, uint32(span.elemsize), destination)
			if !ok {
				ddiastPoisonAndRetire(span, index, processor, knobs)
				break
			}
			kind = oldKind
			if oldKind == 1 && requestedKind == 2 {
				kind = 2
			}
		}
		count := ddiastMapSegments(dst, dstLen, srcs, segs, sources, work, &budget, kind, self, usable, knobs)
		ctx := ddiastCopyContext{out: output, source: mapped, sources: count, start: uint32(offset), end: uint32(offset + dstLen),
			extent: uint32(span.elemsize), kind: kind, wasKind: oldKind, base: uintptr(dst) - offset, self: self, budget: &budget, cache: (*[64]ddiastRange)(ddheapunsafe.Pointer(&work.cache[0])), knobs: knobs, usable: usable, sourceReady: true}
		ddiastCopyPrepare(destination, oldCount, &ctx)
		fail := false
		if knobs&ddiastKnobMapFailures != 0 {
			fail = ddiastKnobFailMap(uint32(attempt))
		}
		if ddiastCopySame(old, oldKind, kind, destination, oldCount, output, ctx.count) {
			if !fail && ddiastCompareEntry(span, index, old, old) {
				result = true
				break
			}
			if attempt == 3 {
				ddiastPoisonAndRetire(span, index, processor, knobs)
			}
			continue
		}
		next, ok := ddiastBuildWriteChain(output, ctx.count, kind, processor, knobs)
		if !ok {
			ddiastCountDrop(processor)
			ddiastPoisonAndRetire(span, index, processor, knobs)
			break
		}
		if ctx.count == 0 && kind == 1 {
			next = ddiastEntryPrivate
		}
		if !fail && ddiastPublishEntry(span, index, old, next, processor, knobs) {
			ddiastCountFirstTaint(old, next, self)
			result = true
			break
		}
		if ddiastRecordEntry(next) {
			ddiastRetireWriter(processor, next, ddiastRetireRecord, knobs)
		}
		if attempt == 3 {
			ddiastPoisonAndRetire(span, index, processor, knobs)
		}
	}
	return result
}

//go:linkname ddiastStartOwner github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenStartOwner
func ddiastStartOwner(slot uint32, generation uint64) bool {
	if ddiastHeapGate.Load() != 1 || slot >= uint32(len(ddiastOwners)) || generation == 0 || generation > ddiastOriginGenerationMask {
		return false
	}
	owner := &ddiastOwners[slot]
	old := owner.Load()
	if old&1 != 0 || old>>1 >= generation || !owner.CompareAndSwap(old, generation<<1|1) {
		return false
	}
	// A write of the last request of the slot can add to the cell after that request ended.
	ddiastOwnerTainted[slot].count.Store(0)
	return true
}

// ddiastTaintedCell counts the objects that got their first taint range in the request of 1 owner slot.
// The padding keeps the counters of 2 slots on different cache lines, for cache lines of 128 bytes at most.
type ddiastTaintedCell struct {
	count ddheapatomic.Uint64
	_     [120]byte
}

var ddiastOwnerTainted [64]ddiastTaintedCell

var (
	_ [128 - ddheapunsafe.Sizeof(ddiastTaintedCell{})]byte
	_ [ddheapunsafe.Sizeof(ddiastTaintedCell{}) - 128]byte
)

// ddiastCountFirstTaint counts 1 for the request owner when a write gave an object its first taint range.
// The caller calls it after the publish, so a write that is tried again is counted 1 time.
//
//go:nosplit
func ddiastCountFirstTaint(old, next uint32, owner uint64) {
	if ddiastRecordEntry(old) || !ddiastRecordEntry(next) {
		return
	}
	owner &= 1<<46 - 1
	slot := uint32(owner >> ddiastOriginSlotShift & 63)
	if owner == 0 || !ddiastOwnerLive(slot, owner&ddiastOriginGenerationMask) {
		return
	}
	ddiastOwnerTainted[slot].count.Add(1)
}

//go:linkname ddiastTakeOwnerTainted github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenTakeOwnerTainted
func ddiastTakeOwnerTainted(slot uint32) uint64 {
	if slot >= uint32(len(ddiastOwnerTainted)) {
		return 0
	}
	return ddiastOwnerTainted[slot].count.Swap(0)
}

//go:linkname ddiastEndOwner github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenEndOwner
func ddiastEndOwner(slot uint32, generation uint64) bool {
	if slot >= uint32(len(ddiastOwners)) || generation == 0 || generation > ddiastOriginGenerationMask ||
		!ddiastOwners[slot].CompareAndSwap(generation<<1|1, generation<<1) {
		return false
	}
	ddiastRetireSnapshot(slot, generation)
	return true
}

//go:linkname ddiastOwnerLive github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenOwnerLive
//go:nosplit
func ddiastOwnerLive(slot uint32, generation uint64) bool {
	return slot < uint32(len(ddiastOwners)) && generation != 0 && generation <= ddiastOriginGenerationMask &&
		ddiastOwners[slot].Load() == generation<<1|1
}

//go:linkname ddiastAttachSnapshot github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenAttachSnapshot
func ddiastAttachSnapshot(slot uint32, generation uint64) bool {
	if ddiastHeapGate.Load() != 1 || !ddiastOwnerLive(slot, generation) {
		return false
	}
	area := &ddiastSnapshotAreas[slot]
	if !area.CompareAndSwap(0, ddiastSnapshotBusy) {
		return false
	}
	entry := ddiastAllocateSnapshot()
	if entry == 0 || uint64(entry) > ddiastSnapshotEntryMask {
		area.Store(0)
		return false
	}
	ddiastSnapshotCursor[slot].Store(generation << 24)
	area.Store(generation<<24 | uint64(entry))
	// EndOwner can see the busy marker before the area is published.
	if !ddiastOwnerLive(slot, generation) {
		ddiastRetireSnapshot(slot, generation)
		return false
	}
	return true
}

//go:nosplit
func ddiastStoreSnapshot(slot uint32, generation uint64, data ddheapunsafe.Pointer, length uintptr) (uint32, bool) {
	if slot >= uint32(len(ddiastSnapshotAreas)) || generation == 0 || generation > ddiastOriginGenerationMask ||
		length == 0 || uint64(length) > ddiastSnapshotSize {
		return 0, false
	}
	descriptor := ddiastSnapshotAreas[slot].Load()
	if descriptor == ddiastSnapshotBusy || descriptor>>24 != generation {
		return 0, false
	}
	entry := uint32(descriptor & ddiastSnapshotEntryMask)
	if entry == 0 || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-1024 {
		return 0, false
	}
	address := ddiastSlabAddress(entry)
	if address == 0 {
		return 0, false
	}
	cursor := &ddiastSnapshotCursor[slot]
	for attempt := 0; attempt < 4; attempt++ {
		current := cursor.Load()
		if current>>24 != generation {
			return 0, false
		}
		used := current & ddiastSnapshotEntryMask
		if used > ddiastSnapshotSize || uint64(length) > ddiastSnapshotSize-used {
			return 0, false
		}
		if cursor.CompareAndSwap(current, current+uint64(length)) {
			for i := uintptr(0); i < length; i++ {
				*(*byte)(ddheapunsafe.Pointer(address + uintptr(used) + i)) = *(*byte)(ddheapunsafe.Pointer(uintptr(data) + i))
			}
			return uint32(used), true
		}
	}
	return 0, false
}

//go:linkname ddiastTestStoreSnapshot github.com/DataDog/dd-iast-go/internal/taint/heapranges.testStoreSnapshot
func ddiastTestStoreSnapshot(slot uint32, generation uint64, data ddheapunsafe.Pointer, length uintptr) (uint32, bool) {
	mp, processor := ddiastEnter()
	if mp == nil {
		return 0, false
	}
	offset, ok := ddiastStoreSnapshot(slot, generation, data, length)
	ddiastLeave(mp, processor)
	KeepAlive(data)
	return offset, ok
}

//go:linkname ddiastRetireSnapshot github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenRetireSnapshot
func ddiastRetireSnapshot(slot uint32, generation uint64) bool {
	knobs := ddiastTestKnobs.Load()
	if slot >= uint32(len(ddiastSnapshotAreas)) || generation == 0 || generation > ddiastOriginGenerationMask || ddiastOwnerLive(slot, generation) {
		return false
	}
	mp, processor := ddiastEnter()
	area := &ddiastSnapshotAreas[slot]
	descriptor := area.Load()
	ok := descriptor != ddiastSnapshotBusy && descriptor>>24 == generation && area.CompareAndSwap(descriptor, 0)
	if ok {
		entry := uint32(descriptor & ddiastSnapshotEntryMask)
		if mp == nil {
			ddiastRetireWriter(ddiastSlabCount, entry, ddiastRetirementSnapshot, knobs)
		} else {
			ddiastRetireWriter(processor, entry, ddiastRetirementSnapshot, knobs)
		}
	}
	if mp != nil {
		ddiastLeave(mp, processor)
	}
	return ok
}

//go:linkname ddiastTestRecord github.com/DataDog/dd-iast-go/internal/taint/heapranges.testRecord
func ddiastTestRecord(offset, length, next uint32) uint32 {
	mp, processor := ddiastEnter()
	if mp == nil {
		return 0
	}
	entry := ddiastAllocateRecord(processor)
	ddiastLeave(mp, processor)
	if entry == 0 {
		return 0
	}
	address := ddiastSlabAddress(entry)
	if address == 0 {
		return 0
	}
	record := (*ddiastRecord)(ddheapunsafe.Pointer(address))
	record.next.Store(next)
	record.count = 1
	record.kind = 0
	record.records = 1
	if next != 0 {
		if nextAddress := ddiastSlabAddress(next); nextAddress != 0 {
			record.records += (*ddiastRecord)(ddheapunsafe.Pointer(nextAddress)).records
		}
	}
	record.ranges = [4]ddiastRange{}
	record.ranges[0].offset = offset
	record.ranges[0].length = length
	return entry
}

//go:linkname ddiastTestChainLengths github.com/DataDog/dd-iast-go/internal/taint/heapranges.testChainLengths
func ddiastTestChainLengths(entry uint32) (uint32, uint32) {
	if entry == 0 {
		return 0, 0
	}
	address := ddiastSlabAddress(entry)
	if address == 0 {
		return 0, ^uint32(0)
	}
	want := uint32((*ddiastRecord)(ddheapunsafe.Pointer(address)).records)
	var count uint32
	for entry != 0 && count <= 16 {
		address = ddiastSlabAddress(entry)
		if address == 0 {
			return want, ^uint32(0)
		}
		count++
		entry = (*ddiastRecord)(ddheapunsafe.Pointer(address)).next.Load()
	}
	if entry != 0 {
		return want, ^uint32(0)
	}
	return want, count
}

//go:linkname ddiastTestRecordDetails github.com/DataDog/dd-iast-go/internal/taint/heapranges.testRecordDetails
func ddiastTestRecordDetails(entry uint32, origin uint64, marks, flags, kind uint8, snapshot uint32) bool {
	address := ddiastSlabAddress(entry)
	if address == 0 {
		return false
	}
	record := (*ddiastRecord)(ddheapunsafe.Pointer(address))
	record.kind = kind
	record.ranges[0].origin = origin
	record.ranges[0].marks = marks
	record.ranges[0].flags = flags
	record.ranges[0].snapshot = snapshot
	return true
}

//go:linkname ddiastTestSpanPoison github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSpanPoison
func ddiastTestSpanPoison(p ddheapunsafe.Pointer, set bool) bool {
	span, _, _ := ddiastClassify(p, 1)
	if span == nil {
		return false
	}
	if set {
		return span.ddiastTaint.CompareAndSwap(0, ddiastSpanPoison)
	}
	return span.ddiastTaint.CompareAndSwap(ddiastSpanPoison, 0)
}

//go:linkname ddiastTestRecordRange github.com/DataDog/dd-iast-go/internal/taint/heapranges.testRecordRange
func ddiastTestRecordRange(entry, index, offset, length uint32, origin uint64, marks, flags uint8, snapshot uint32) bool {
	address := ddiastSlabAddress(entry)
	if address == 0 || index >= 4 {
		return false
	}
	record := (*ddiastRecord)(ddheapunsafe.Pointer(address))
	record.ranges[index] = ddiastRange{offset: offset, length: length, origin: origin, marks: marks, flags: flags, snapshot: snapshot}
	if record.count <= uint8(index) {
		record.count = uint8(index) + 1
	}
	return true
}

//go:linkname ddiastTestRangeLimit github.com/DataDog/dd-iast-go/internal/taint/heapranges.testRangeLimit
func ddiastTestRangeLimit(limit uint32) {
	ddiastSetTestKnob(&ddiastRangeLimit, ddiastKnobRangeLimit, limit)
}

//go:linkname ddiastTestRangeCollapses github.com/DataDog/dd-iast-go/internal/taint/heapranges.testRangeCollapses
func ddiastTestRangeCollapses() uint64 { return ddiastRangesCollapsed.Load() }

//go:linkname ddiastTestSnapshot github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSnapshot
func ddiastTestSnapshot(slot uint32, generation uint64, data ddheapunsafe.Pointer, length uintptr) bool {
	if slot >= uint32(len(ddiastSnapshotAreas)) || generation == 0 || generation > ddiastOriginGenerationMask || uint64(length) > ddiastSnapshotSize {
		return false
	}
	entry := ddiastAllocateSnapshot()
	address := ddiastSlabAddress(entry)
	if entry == 0 || address == 0 {
		return false
	}
	for i := uintptr(0); i < length; i++ {
		*(*byte)(ddheapunsafe.Pointer(address + i)) = *(*byte)(ddheapunsafe.Pointer(uintptr(data) + i))
	}
	KeepAlive(data)
	return ddiastSnapshotAreas[slot].CompareAndSwap(0, generation<<24|uint64(entry))
}

//go:linkname ddiastTestSetGate github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSetGate
func ddiastTestSetGate(value uint32) { ddiastHeapGate.Store(value) }

//go:linkname ddiastTestSetProbe github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSetProbe
func ddiastTestSetProbe(p ddheapunsafe.Pointer, n uintptr) {
	start := uintptr(p)
	if start == 0 || n == 0 || n > ^uintptr(0)-start {
		ddiastProbeStart.Store(0)
		ddiastProbeEnd.Store(0)
		return
	}
	ddiastProbeEnd.Store(start + n)
	ddiastProbeStart.Store(start)
}

//go:linkname ddiastInspectClassify github.com/DataDog/dd-iast-go/internal/taint/heapranges.inspectClassify
func ddiastInspectClassify(p ddheapunsafe.Pointer, n uintptr) (uintptr, uintptr, uint32, bool) {
	span, offset, index := ddiastClassify(p, n)
	if span == nil {
		return 0, 0, 0, false
	}
	return offset, span.elemsize, index, true
}

//go:linkname ddiastStackClassify github.com/DataDog/dd-iast-go/internal/taint/heapranges.stackClassify
func ddiastStackClassify() bool {
	var value [64]byte
	address := uintptr(ddheapunsafe.Pointer(&value[0]))
	g := getg()
	span, _, _ := ddiastClassify(ddheapunsafe.Pointer(&value[0]), 1)
	return address >= g.stack.lo && address < g.stack.hi && span == nil
}

const (
	ddiastSlabCount = 1024
	ddiastSlabUnits = 1 << 14
	ddiastSlabBusy  = ^uint32(0)
)

type ddiastSlab struct {
	base uintptr
	bump ddheapatomic.Uint32
	next uint32
}

var (
	ddiastSlabs        [ddiastSlabCount]ddiastSlab
	ddiastSlabsUsed    ddheapatomic.Uint32
	ddiastReadyHead    ddheapatomic.Uint32
	ddiastReadyCount   ddheapatomic.Uint32
	ddiastCurrentSlab  ddheapatomic.Uint32
	ddiastSlabTailLost ddheapatomic.Uint64
	ddiastRefill       ddheapatomic.Uint32
	ddiastQueues       [ddiastSlabCount]ddheapatomic.Uint32
	ddiastRetireState  [ddiastSlabCount]ddiastRetirementState
	ddiastNoPLost      ddheapatomic.Uint64
)

var (
	ddiastNoPLostRecordUnits     ddheapatomic.Uint64
	ddiastNoPLostSnapshotUnits   ddheapatomic.Uint64
	ddiastSnapshotUnitsAllocated ddheapatomic.Uint64
	ddiastQueueUnitsAllocated    ddheapatomic.Uint64
)

var (
	ddiastNoPDrop         ddheapatomic.Uint64
	ddiastNoPRecordBump   ddheapatomic.Uint64
	ddiastNoPRecordPop    ddheapatomic.Uint64
	ddiastRecordsRecycled ddheapatomic.Uint64
)

type ddiastRetirementState struct {
	producer             ddheapatomic.Uint32
	consumer             ddheapatomic.Uint32
	lost                 ddheapatomic.Uint64
	swept                ddheapatomic.Uint64
	reusable             ddheapatomic.Uint64
	dropped              ddheapatomic.Uint64
	bumped               ddheapatomic.Uint64
	popped               ddheapatomic.Uint64
	retiredRecordUnits   ddheapatomic.Uint64
	retiredSnapshotUnits ddheapatomic.Uint64
	lostRecordUnits      ddheapatomic.Uint64
	lostSnapshotUnits    ddheapatomic.Uint64
	_                    [40]byte
}

//go:linkname ddiastDroppedWrites github.com/DataDog/dd-iast-go/internal/taint/heapranges.wovenDroppedWrites
func ddiastDroppedWrites() uint64 {
	total := ddiastNoPDrop.Load()
	for i := range ddiastRetireState {
		total += ddiastRetireState[i].dropped.Load()
	}
	return total
}

//go:linkname ddiastTestRecordDrops github.com/DataDog/dd-iast-go/internal/taint/heapranges.testRecordDrops
func ddiastTestRecordDrops() uint64 {
	total := ddiastNoPDrop.Load()
	for i := range ddiastRetireState {
		total += ddiastRetireState[i].dropped.Load()
	}
	return total
}

type ddiastRetirement struct {
	entry uint32
	kind  uint32
	epoch uint64
}

var (
	_ [16 - ddheapunsafe.Sizeof(ddiastRetirement{})]byte
	_ [ddheapunsafe.Sizeof(ddiastRetirement{}) - 16]byte
	_ [128 - ddheapunsafe.Sizeof(ddiastRetirementState{})]byte
	_ [ddheapunsafe.Sizeof(ddiastRetirementState{}) - 128]byte
)

const (
	ddiastRetirementCapacity = 1024
	ddiastRetireRecord       = 1
	ddiastRetirementSnapshot = 2
)

//go:nosplit
func ddiastRecordEntry(entry uint32) bool {
	return entry != 0 && entry != ddiastEntryPoison && entry != ddiastEntryPrivate
}

//go:nosplit
func ddiastRetireReserve(index, entry, kind uint32) (*ddiastRetirementState, uint32, bool) {
	if !ddiastRecordEntry(entry) {
		return nil, 0, false
	}
	units := uint32(1026)
	if kind == ddiastRetireRecord {
		address := ddiastSlabAddress(entry)
		if address == 0 || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-2 {
			return nil, 0, false
		}
		units = uint32((*ddiastRecord)(ddheapunsafe.Pointer(address)).records) * 2
	}
	if index >= uint32(len(ddiastRetireState)) {
		ddiastNoPLost.Store(ddiastNoPLost.Load() + 1)
		counter := &ddiastNoPLostRecordUnits
		if kind == ddiastRetirementSnapshot {
			counter = &ddiastNoPLostSnapshotUnits
		}
		counter.Store(counter.Load() + uint64(units))
		return nil, 0, false
	}
	state := (*ddiastRetirementState)(ddheapunsafe.Pointer(uintptr(ddheapunsafe.Pointer(&ddiastRetireState[0])) + uintptr(index)*ddheapunsafe.Sizeof(ddiastRetirementState{})))
	queueWord := (*ddheapatomic.Uint32)(ddheapunsafe.Pointer(uintptr(ddheapunsafe.Pointer(&ddiastQueues[0])) + uintptr(index)*ddheapunsafe.Sizeof(ddheapatomic.Uint32{})))
	queue := queueWord.Load()
	if queue == 0 || (queue-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-256 {
		state.lost.Store(state.lost.Load() + 1)
		counter := &state.lostRecordUnits
		if kind == ddiastRetirementSnapshot {
			counter = &state.lostSnapshotUnits
		}
		counter.Store(counter.Load() + uint64(units))
		return nil, 0, false
	}
	address := ddiastSlabAddress(queue)
	producer, consumer := state.producer.Load(), state.consumer.Load()
	if address == 0 || producer-consumer >= ddiastRetirementCapacity {
		state.lost.Store(state.lost.Load() + 1)
		counter := &state.lostRecordUnits
		if kind == ddiastRetirementSnapshot {
			counter = &state.lostSnapshotUnits
		}
		counter.Store(counter.Load() + uint64(units))
		return nil, 0, false
	}
	slot := (*ddiastRetirement)(ddheapunsafe.Pointer(address + uintptr(producer%ddiastRetirementCapacity)*16))
	slot.entry = entry
	slot.kind = kind | units<<8
	slot.epoch = ddiastEpoch.Load()
	counter := &state.retiredRecordUnits
	if kind == ddiastRetirementSnapshot {
		counter = &state.retiredSnapshotUnits
	}
	counter.Store(counter.Load() + uint64(units))
	return state, producer, true
}

//go:nosplit
func ddiastRetire(index, entry, kind uint32) bool {
	state, producer, ok := ddiastRetireReserve(index, entry, kind)
	if ok {
		state.producer.Store(producer + 1)
	}
	return ok
}

//go:nosplit
func ddiastRetireWriter(index, entry, kind, knobs uint32) bool {
	state, producer, ok := ddiastRetireReserve(index, entry, kind)
	if !ok {
		return false
	}
	if knobs&ddiastKnobPauseRetire != 0 {
		ddiastKnobWaitRetire()
	}
	state.producer.Store(producer + 1)
	return true
}

var (
	ddiastNoPSwept    ddheapatomic.Uint64
	ddiastNoPReusable ddheapatomic.Uint64
)

//go:nosplit
func ddiastClearProcessor() (*m, uint32) {
	mp := acquirem()
	processor := mp.p.ptr()
	if processor == nil || uint32(processor.id) >= ddiastSlabCount {
		return mp, ddiastSlabCount
	}
	return mp, uint32(processor.id)
}

//go:nosplit
func ddiastCountCleared(processor, entry uint32, sweep bool) {
	if entry == 0 {
		return
	}
	if processor < ddiastSlabCount {
		state := (*ddiastRetirementState)(ddheapunsafe.Pointer(uintptr(ddheapunsafe.Pointer(&ddiastRetireState[0])) + uintptr(processor)*ddheapunsafe.Sizeof(ddiastRetirementState{})))
		if sweep {
			state.swept.Store(state.swept.Load() + 1)
		} else {
			state.reusable.Store(state.reusable.Load() + 1)
		}
	} else if sweep {
		ddiastNoPSwept.Store(ddiastNoPSwept.Load() + 1)
	} else {
		ddiastNoPReusable.Store(ddiastNoPReusable.Load() + 1)
	}
	if ddiastRecordEntry(entry) {
		ddiastRetire(processor, entry, ddiastRetireRecord)
	}
}

//go:nosplit
func ddiastClearTableSlot(table *ddiastTable, index, processor uint32, sweep bool) {
	entry := (*ddheapatomic.Uint32)(ddheapunsafe.Pointer(uintptr(ddheapunsafe.Pointer(&table.entries[0])) + uintptr(index)*ddheapunsafe.Sizeof(ddheapatomic.Uint32{})))
	if entry.Load() == 0 {
		return
	}
	ddiastCountCleared(processor, entry.Swap(0), sweep)
}

//go:noinline
//go:nowritebarrierrec
//go:nosplit
func ddiastKnobHookDisabled(bit uint32) bool { return ddiastClearHooksOff.Load()&bit != 0 }

//go:noinline
//go:nowritebarrierrec
//go:nosplit
func ddiastKnobRecordReusable(ptr uintptr) {
	if watched := ddiastWatchM.Load(); watched != 0 && uint64(getg().m.id)+1 == watched {
		index := ddiastWatchCount
		ddiastWatchPointers[index&255] = ptr
		ddiastWatchCount = index + 1
	}
}

//go:nowritebarrierrec
//go:nosplit
func ddiastSweepTaint(span *mspan) {
	if ddiastHeapGate.Load() != 1 || span.gcmarkBits == nil {
		return
	}
	knobs := ddiastTestKnobs.Load()
	if knobs&ddiastKnobHooksOff != 0 {
		if ddiastKnobHookDisabled(1) {
			return
		}
	}
	state := span.ddiastTaint.Load()
	if state == 0 || span.nelems == 0 || span.nelems > 1024 {
		return
	}
	mp, processor := ddiastClearProcessor()
	var table *ddiastTable
	stale := false
	if state&ddiastSpanTagMask == 0 {
		table = (*ddiastTable)(ddheapunsafe.Pointer(uintptr(state)))
		base := table.base.Load()
		if base == 0 {
			releasem(mp)
			return
		}
		stale = base != uint64(span.base())
	}
	var marked bool
	for index := uint32(0); index < uint32(span.nelems); index++ {
		bits := *(*uint8)(ddheapunsafe.Pointer(uintptr(ddheapunsafe.Pointer(span.gcmarkBits)) + uintptr(index>>3)))
		live := bits&(uint8(1)<<(index&7)) != 0
		marked = marked || live
		if live && !stale {
			continue
		}
		if table != nil {
			ddiastClearTableSlot(table, index, processor, true)
		} else if state&ddiastSpanTagMask == ddiastSpanInline && span.nelems == 1 {
			old := span.ddiastTaint.Swap(0)
			ddiastCountCleared(processor, uint32(old>>32), true)
		}
	}
	if table != nil && (!marked || stale) {
		if stale {
			for index := uint32(span.nelems); index < 1024; index++ {
				ddiastClearTableSlot(table, index, processor, true)
			}
		}
		table.base.Store(0)
	} else if state == ddiastSpanPoison && !marked {
		span.ddiastTaint.Store(0)
	}
	releasem(mp)
}

//go:nowritebarrierrec
//go:nosplit
func ddiastReusableTaint(ptr uintptr) {
	if !runtimeFreegcEnabled || ddiastHeapGate.Load() != 1 {
		return
	}
	knobs := ddiastTestKnobs.Load()
	if knobs&ddiastKnobHooksOff != 0 {
		if ddiastKnobHookDisabled(2) {
			return
		}
	}
	if knobs&ddiastKnobWatchReusable != 0 {
		ddiastKnobRecordReusable(ptr)
	}
	span := spanOfHeap(ptr)
	if span == nil || span.elemsize == 0 {
		return
	}
	index := span.objIndex(ptr)
	if index >= uintptr(span.nelems) || index >= 1024 {
		return
	}
	state := span.ddiastTaint.Load()
	if state == 0 || state == ddiastSpanPoison {
		return
	}
	mp, processor := ddiastClearProcessor()
	if state&ddiastSpanTagMask == ddiastSpanInline && span.nelems == 1 {
		old := span.ddiastTaint.Swap(0)
		ddiastCountCleared(processor, uint32(old>>32), false)
	} else if state&ddiastSpanTagMask == 0 {
		table := (*ddiastTable)(ddheapunsafe.Pointer(uintptr(state)))
		if table.base.Load() == uint64(span.base()) {
			ddiastClearTableSlot(table, uint32(index), processor, false)
		}
	}
	releasem(mp)
}

// The heap never owns this span, so its mark bits are independent of GC.
var (
	ddiastFixtureSpan    mspan
	ddiastFixtureMarks   [128]gcBits
	ddiastFixtureObjects [1024]uint64
	ddiastFixtureTable   uint32
)

//go:linkname ddiastTestSweepFixtureReset github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSweepFixtureReset
func ddiastTestSweepFixtureReset() bool {
	if ddiastHeapGate.Load() != 1 {
		return false
	}
	for i := range ddiastRetireState {
		state := &ddiastRetireState[i]
		if state.producer.Load() != state.consumer.Load() {
			return false
		}
	}
	if ddiastFixtureTable == 0 {
		entry := ddiastAllocateUnits(65)
		if entry == 0 {
			return false
		}
		address := ddiastSlabAddress(entry)
		if address == 0 {
			return false
		}
		ddiastFixtureTable = entry
		ddiastFixtureSpan.nelems = 1024
		ddiastFixtureSpan.elemsize = 8
		ddiastFixtureSpan.startAddr = uintptr(ddheapunsafe.Pointer(&ddiastFixtureObjects[0]))
		ddiastFixtureSpan.gcmarkBits = &ddiastFixtureMarks[0]
		ddiastFixtureSpan.ddiastTaint.Store(uint64(address))
	}
	table := (*ddiastTable)(ddheapunsafe.Pointer(ddiastSlabAddress(ddiastFixtureTable)))
	for i := range table.entries {
		if table.entries[i].Load() != 0 {
			return false
		}
	}
	table.base.Store(uint64(ddiastFixtureSpan.base()))
	mp, processor := ddiastEnter()
	if mp == nil {
		return false
	}
	for i := range table.entries {
		entry := ddiastAllocateRecord(processor)
		if entry == 0 {
			ddiastLeave(mp, processor)
			return false
		}
		record := (*ddiastRecord)(ddheapunsafe.Pointer(ddiastSlabAddress(entry)))
		record.next.Store(0)
		record.count = 1
		record.kind = 0
		record.records = 1
		record.ranges[0] = ddiastRange{length: 1, origin: 1}
		table.entries[i].Store(entry)
	}
	ddiastLeave(mp, processor)
	return true
}

//go:linkname ddiastTestSweepFixtureRun github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSweepFixtureRun
func ddiastTestSweepFixtureRun() { ddiastSweepTaint(&ddiastFixtureSpan) }

//go:linkname ddiastTestSweepFixtureEntries github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSweepFixtureEntries
func ddiastTestSweepFixtureEntries(out *[1024]uint32) uint64 {
	if ddiastFixtureTable == 0 {
		return 0
	}
	table := (*ddiastTable)(ddheapunsafe.Pointer(ddiastSlabAddress(ddiastFixtureTable)))
	for i := range table.entries {
		out[i] = table.entries[i].Load()
	}
	return table.base.Load()
}

//go:linkname ddiastTestQueueDepth github.com/DataDog/dd-iast-go/internal/taint/heapranges.testQueueDepth
func ddiastTestQueueDepth(index uint32) uint32 {
	if index >= ddiastSlabCount {
		return 0
	}
	state := &ddiastRetireState[index]
	return state.producer.Load() - state.consumer.Load()
}

//go:linkname ddiastTestFreeUnits github.com/DataDog/dd-iast-go/internal/taint/heapranges.testFreeUnits
func ddiastTestFreeUnits() (uint64, bool) {
	var units uint64
	for i := uint32(0); i < ddiastSlabsUsed.Load(); i++ {
		used := ddiastSlabs[i].bump.Load()
		if used > ddiastSlabUnits {
			return 0, false
		}
		units += uint64(ddiastSlabUnits - used)
	}
	for _, list := range [2]*ddheapatomic.Uint64{&ddiastFreeRecords, &ddiastFreeSnapshots} {
		entry := uint32(list.Load())
		var count uint32
		for entry != 0 {
			address := ddiastSlabAddress(entry)
			if address == 0 || count >= ddiastSlabCount*ddiastSlabUnits/2 {
				return 0, false
			}
			if list == &ddiastFreeRecords {
				units += 2
			} else {
				units += 1026
			}
			count++
			entry = (*ddiastRecord)(ddheapunsafe.Pointer(address)).next.Load()
		}
	}
	return units, true
}

//go:linkname ddiastTestRetireTotals github.com/DataDog/dd-iast-go/internal/taint/heapranges.testRetireTotals
func ddiastTestRetireTotals() (retired, lost uint64) {
	lost = ddiastNoPLost.Load()
	for i := range ddiastRetireState {
		retired += uint64(ddiastRetireState[i].producer.Load())
		lost += ddiastRetireState[i].lost.Load()
	}
	return retired, lost
}

//go:linkname ddiastTestWatchReusable github.com/DataDog/dd-iast-go/internal/taint/heapranges.testWatchReusable
func ddiastTestWatchReusable(on bool) {
	if on {
		ddiastWatchCount = 0
		ddiastWatchM.Store(uint64(getg().m.id) + 1)
		ddiastTestKnobs.Or(ddiastKnobWatchReusable)
	} else {
		ddiastWatchM.Store(0)
		ddiastTestKnobs.And(^ddiastKnobWatchReusable)
	}
}

//go:linkname ddiastTestReadReusable github.com/DataDog/dd-iast-go/internal/taint/heapranges.testReadReusable
func ddiastTestReadReusable(output *[256]uintptr) uint32 {
	count := ddiastWatchCount
	*output = ddiastWatchPointers
	if count > uint32(len(ddiastWatchPointers)) {
		return uint32(len(ddiastWatchPointers))
	}
	return count
}

//go:linkname ddiastTestFreegcEnabled github.com/DataDog/dd-iast-go/internal/taint/heapranges.testFreegcEnabled
func ddiastTestFreegcEnabled() bool { return runtimeFreegcEnabled }

//go:linkname ddiastTestFreegc github.com/DataDog/dd-iast-go/internal/taint/heapranges.testFreegc
func ddiastTestFreegc(p ddheapunsafe.Pointer, size uintptr) bool { return freegc(p, size, true) }

//go:linkname ddiastTestClearOnProcessor github.com/DataDog/dd-iast-go/internal/taint/heapranges.testClearOnProcessor
func ddiastTestClearOnProcessor(p ddheapunsafe.Pointer, processor uint32) bool {
	span, _, index := ddiastClassify(p, 1)
	if span == nil {
		return false
	}
	state := span.ddiastTaint.Load()
	mp := acquirem()
	if state&ddiastSpanTagMask == ddiastSpanInline && span.nelems == 1 {
		old := span.ddiastTaint.Swap(0)
		ddiastCountCleared(processor, uint32(old>>32), true)
	} else if state != 0 && state&ddiastSpanTagMask == 0 {
		table := (*ddiastTable)(ddheapunsafe.Pointer(uintptr(state)))
		if table.base.Load() != uint64(span.base()) {
			releasem(mp)
			return false
		}
		ddiastClearTableSlot(table, index, processor, true)
	} else {
		releasem(mp)
		return false
	}
	releasem(mp)
	KeepAlive(p)
	return true
}

//go:linkname ddiastTestClearHooksOff github.com/DataDog/dd-iast-go/internal/taint/heapranges.testClearHooksOff
func ddiastTestClearHooksOff(value uint32) {
	ddiastSetTestKnob(&ddiastClearHooksOff, ddiastKnobHooksOff, value)
}

//go:linkname ddiastTestClearHookCounts github.com/DataDog/dd-iast-go/internal/taint/heapranges.testClearHookCounts
func ddiastTestClearHookCounts() (uint64, uint64, uint64, uint64) {
	var swept, reusable uint64
	for index := range ddiastRetireState {
		swept += ddiastRetireState[index].swept.Load()
		reusable += ddiastRetireState[index].reusable.Load()
	}
	return swept, reusable, ddiastNoPSwept.Load(), ddiastNoPReusable.Load()
}

//go:linkname ddiastTestRetire github.com/DataDog/dd-iast-go/internal/taint/heapranges.testRetire
func ddiastTestRetire(index, entry, kind uint32) bool {
	knobs := ddiastTestKnobs.Load()
	mp := acquirem()
	ok := ddiastRetireWriter(index, entry, kind, knobs)
	releasem(mp)
	return ok
}

//go:linkname ddiastTestRetirement github.com/DataDog/dd-iast-go/internal/taint/heapranges.testRetirement
func ddiastTestRetirement(index, position uint32) (uint32, uint32, uint64, uint32, uint64) {
	if index >= uint32(len(ddiastRetireState)) {
		return 0, 0, 0, 0, ddiastNoPLost.Load()
	}
	state := &ddiastRetireState[index]
	producer := state.producer.Load()
	queue := ddiastQueues[index].Load()
	address := ddiastSlabAddress(queue)
	if address == 0 || position >= producer || producer-position > ddiastRetirementCapacity {
		return 0, 0, 0, producer, state.lost.Load()
	}
	slot := (*ddiastRetirement)(ddheapunsafe.Pointer(address + uintptr(position%ddiastRetirementCapacity)*16))
	return slot.entry, slot.kind & 255, slot.epoch, producer, state.lost.Load()
}

var (
	ddiastFreeRecords   ddheapatomic.Uint64
	ddiastFreeSnapshots ddheapatomic.Uint64
	ddiastReclaimLost   ddheapatomic.Uint64
)

var (
	ddiastReclaimedRecordUnits     ddheapatomic.Uint64
	ddiastReclaimedSnapshotUnits   ddheapatomic.Uint64
	ddiastReclaimLostRecordUnits   ddheapatomic.Uint64
	ddiastReclaimLostSnapshotUnits ddheapatomic.Uint64
)

//go:nowritebarrierrec
//go:nosplit
func ddiastWaitPause(flag *ddheapatomic.Uint32, waitForZero bool) {
	if GOOS != "linux" && GOOS != "darwin" {
		return
	}
	start := nanotime()
	for (flag.Load() == 0) == waitForZero {
		if nanotime()-start >= 2_000_000_000 {
			ddiastPauseTimeout.Store(1)
			if waitForZero {
				flag.Store(1)
			} else {
				flag.Store(0)
			}
			return
		}
		procyield(30)
		osyield()
	}
}

//go:noinline
//go:nowritebarrierrec
//go:nosplit
func ddiastKnobWaitRetire() {
	if watched := ddiastPauseRetire.Load(); watched != 0 && uint64(getg().m.id)+1 == watched {
		ddiastRetirePaused.Store(1)
		ddiastWaitPause(&ddiastRetireRelease, true)
		ddiastRetirePaused.Store(0)
	}
}

//go:noinline
//go:nosplit
func ddiastKnobWaitPublish() {
	if ddiastPausePublish.Load() == 1 && ddiastPausePublish.CompareAndSwap(1, 2) {
		ddiastPublishPaused.Store(1)
		ddiastWaitPause(&ddiastPausePublish, false)
		ddiastPublishPaused.Store(0)
	}
}

//go:noinline
//go:nosplit
func ddiastKnobWaitReader(knobs uint32) {
	if ddiastPauseReader.Load() == 1 && ddiastPauseReader.CompareAndSwap(1, 2) {
		if knobs&ddiastKnobSkipAnnounce != 0 {
			ddiastAnnouncements[uint32(getg().m.p.ptr().id)].Store(0)
		}
		ddiastReaderPaused.Store(1)
		ddiastWaitPause(&ddiastPauseReader, false)
		ddiastReaderPaused.Store(0)
	}
}

//go:noinline
//go:nosplit
func ddiastKnobWaitPop() {
	if ddiastPausePop.Load() == 1 && ddiastPausePop.CompareAndSwap(1, 2) {
		ddiastPopPaused.Store(1)
		ddiastWaitPause(&ddiastPausePop, false)
		ddiastPopPaused.Store(0)
	}
}

//go:noinline
//go:nosplit
func ddiastKnobWaitBatch() {
	if ddiastPauseBatch.Load() != 0 {
		ddiastBatchPaused.Store(1)
		ddiastWaitPause(&ddiastPauseBatch, false)
		ddiastBatchPaused.Store(0)
	}
}

//go:linkname ddiastTestPauseRetire github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPauseRetire
func ddiastTestPauseRetire(on bool) {
	if on {
		ddiastRetireRelease.Store(0)
		ddiastPauseRetire.Store(uint64(getg().m.id) + 1)
		ddiastTestKnobs.Or(ddiastKnobPauseRetire)
	} else {
		ddiastRetireRelease.Store(1)
		ddiastPauseRetire.Store(0)
		ddiastTestKnobs.And(^ddiastKnobPauseRetire)
	}
}

//go:linkname ddiastTestRetirePaused github.com/DataDog/dd-iast-go/internal/taint/heapranges.testRetirePaused
func ddiastTestRetirePaused() bool { return ddiastRetirePaused.Load() != 0 }

//go:nosplit
func ddiastKnobWaitSlab() {
	if watched := ddiastPauseSlab.Load(); watched != 0 && uint64(getg().m.id)+1 == watched {
		ddiastSlabPaused.Store(1)
		ddiastWaitPause(&ddiastSlabRelease, true)
		ddiastSlabPaused.Store(0)
	}
}

//go:linkname ddiastTestPauseSlab github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPauseSlab
func ddiastTestPauseSlab(on bool) {
	if on {
		ddiastSlabRelease.Store(0)
		ddiastPauseSlab.Store(uint64(getg().m.id) + 1)
		ddiastTestKnobs.Or(ddiastKnobPauseSlab)
	} else {
		ddiastSlabRelease.Store(1)
		ddiastPauseSlab.Store(0)
		ddiastTestKnobs.And(^ddiastKnobPauseSlab)
	}
}

//go:linkname ddiastTestSlabPaused github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSlabPaused
func ddiastTestSlabPaused() bool { return ddiastSlabPaused.Load() != 0 }

//go:linkname ddiastTestPauseTimeout github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPauseTimeout
func ddiastTestPauseTimeout() bool { return ddiastPauseTimeout.Load() != 0 }

//go:nosplit
func ddiastPopFree(head *ddheapatomic.Uint64) uint32 {
	knobs := ddiastTestKnobs.Load()
	for attempt := 0; attempt < 4; attempt++ {
		old := head.Load()
		entry := uint32(old)
		if entry == 0 {
			return 0
		}
		address := ddiastSlabAddress(entry)
		if !ddiastRecordEntry(entry) || address == 0 || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-2 {
			return 0
		}
		record := (*ddiastRecord)(ddheapunsafe.Pointer(address))
		next := record.next.Load()
		if head == &ddiastFreeRecords && knobs&ddiastKnobPausePop != 0 {
			ddiastKnobWaitPop()
		}
		replacement := uint64(uint32(old>>32)+1)<<32 | uint64(next)
		if head.CompareAndSwap(old, replacement) {
			return entry
		}
	}
	return 0
}

func ddiastPushFree(head *ddheapatomic.Uint64, entry uint32) {
	record := (*ddiastRecord)(ddheapunsafe.Pointer(ddiastSlabAddress(entry)))
	for {
		old := head.Load()
		record.next.Store(uint32(old))
		replacement := uint64(uint32(old>>32)+1)<<32 | uint64(entry)
		if head.CompareAndSwap(old, replacement) {
			return
		}
	}
}

//go:nosplit
func ddiastAllocateRecord(processor uint32) uint32 {
	entry := ddiastPopFree(&ddiastFreeRecords)
	popped := entry != 0
	if !popped {
		entry = ddiastAllocateUnits(2)
	}
	if entry != 0 {
		counter := &ddiastNoPRecordBump
		if processor < ddiastSlabCount {
			counter = &ddiastRetireState[processor].bumped
		}
		if popped {
			counter = &ddiastNoPRecordPop
			if processor < ddiastSlabCount {
				counter = &ddiastRetireState[processor].popped
			}
		}
		counter.Store(counter.Load() + 1)
	}
	return entry
}

//go:linkname ddiastReadMemoryCounters github.com/DataDog/dd-iast-go/internal/taint/heapranges.readMemoryCounters
func ddiastReadMemoryCounters(out *[14]uint64) {
	out[0] = ddiastReclaimedRecordUnits.Load()
	out[1] = ddiastReclaimedSnapshotUnits.Load()
	out[2] = ddiastReclaimLostRecordUnits.Load()
	out[3] = ddiastReclaimLostSnapshotUnits.Load()
	out[4], out[5] = 0, 0
	out[6] = ddiastNoPLostRecordUnits.Load()
	out[7] = ddiastNoPLostSnapshotUnits.Load()
	for i := range ddiastRetireState {
		state := &ddiastRetireState[i]
		out[4] += state.retiredRecordUnits.Load()
		out[5] += state.retiredSnapshotUnits.Load()
		out[6] += state.lostRecordUnits.Load()
		out[7] += state.lostSnapshotUnits.Load()
	}
	out[8] = (ddiastNoPRecordBump.Load() + ddiastNoPRecordPop.Load()) * 2
	for i := range ddiastRetireState {
		state := &ddiastRetireState[i]
		out[8] += (state.bumped.Load() + state.popped.Load()) * 2
	}
	out[9] = ddiastSnapshotUnitsAllocated.Load()
	out[10] = ddiastTablesCreated.Load()
	out[11] = ddiastQueueUnitsAllocated.Load()
	out[12] = ddiastTableUnitsLost.Load()
	out[13] = ddiastSlabTailLost.Load()
}

//go:linkname ddiastTestRecordCounts github.com/DataDog/dd-iast-go/internal/taint/heapranges.testRecordCounts
func ddiastTestRecordCounts() (uint64, uint64, uint64) {
	bumped, popped := ddiastNoPRecordBump.Load(), ddiastNoPRecordPop.Load()
	for i := range ddiastRetireState {
		bumped += ddiastRetireState[i].bumped.Load()
		popped += ddiastRetireState[i].popped.Load()
	}
	return bumped, popped, ddiastRecordsRecycled.Load()
}

func ddiastRecycleChain(entry uint32) bool {
	var entries [16]uint32
	count := 0
	for count < len(entries) && entry != 0 {
		address := ddiastSlabAddress(entry)
		if !ddiastRecordEntry(entry) || address == 0 || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-2 {
			return false
		}
		for i := 0; i < count; i++ {
			if entries[i] == entry {
				return false
			}
		}
		entries[count] = entry
		count++
		record := (*ddiastRecord)(ddheapunsafe.Pointer(address))
		entry = record.next.Load()
	}
	if entry != 0 {
		return false
	}
	for i := 0; i < count; i++ {
		ddiastPushFree(&ddiastFreeRecords, entries[i])
	}
	ddiastRecordsRecycled.Add(int64(count))
	return true
}

func ddiastRecycleSnapshot(entry uint32) bool {
	if entry == 0 || (entry-1)&(ddiastSlabUnits-1) > ddiastSlabUnits-1026 || ddiastSlabAddress(entry) == 0 {
		return false
	}
	node := entry + 1024
	record := (*ddiastRecord)(ddheapunsafe.Pointer(ddiastSlabAddress(node)))
	if record.ranges[0].offset != entry {
		return false
	}
	ddiastPushFree(&ddiastFreeSnapshots, node)
	return true
}

func ddiastAllocateSnapshot() uint32 {
	mp, processor := ddiastEnter()
	if mp == nil {
		return 0
	}
	node := ddiastPopFree(&ddiastFreeSnapshots)
	var entry uint32
	if node != 0 {
		record := (*ddiastRecord)(ddheapunsafe.Pointer(ddiastSlabAddress(node)))
		entry = record.ranges[0].offset
	}
	ddiastLeave(mp, processor)
	if entry != 0 {
		ddiastSnapshotUnitsAllocated.Add(1026)
		return entry
	}
	// The list node stays outside the bytes a new owner can write.
	entry = ddiastAllocateUnits(1026)
	if entry != 0 {
		record := (*ddiastRecord)(ddheapunsafe.Pointer(ddiastSlabAddress(entry + 1024)))
		record.ranges[0].offset = entry
		ddiastSnapshotUnitsAllocated.Add(1026)
	}
	return entry
}

//go:linkname ddiastTakeReclaimBatch github.com/DataDog/dd-iast-go/internal/taint/heapranges.takeReclaimBatch
func ddiastTakeReclaimBatch(batch *[1024]uint32) {
	knobs := ddiastTestKnobs.Load()
	for i := range batch {
		batch[i] = ddiastRetireState[i].producer.Load()
	}
	if knobs&ddiastKnobPauseBatch != 0 {
		ddiastKnobWaitBatch()
	}
}

//go:linkname ddiastReclaimBatch github.com/DataDog/dd-iast-go/internal/taint/heapranges.reclaimBatch
func ddiastReclaimBatch(batch *[1024]uint32) {
	epoch := ddiastEpoch.Load()
	if epoch == 0 || epoch == ^uint64(0) {
		return
	}
	epoch = ddiastEpoch.Add(1)
	oldest := epoch
	for i := range ddiastAnnouncements {
		announced := ddiastAnnouncements[i].Load()
		if announced != 0 && announced < oldest {
			oldest = announced
		}
	}
	for i := range batch {
		state := &ddiastRetireState[i]
		consumer, end := state.consumer.Load(), batch[i]
		queue := ddiastQueues[i].Load()
		address := ddiastSlabAddress(queue)
		if address == 0 {
			continue
		}
		for consumer != end {
			slot := (*ddiastRetirement)(ddheapunsafe.Pointer(address + uintptr(consumer%ddiastRetirementCapacity)*16))
			if slot.epoch >= oldest {
				break
			}
			ok := false
			kind, units := slot.kind&255, uint64(slot.kind>>8)
			if kind == ddiastRetireRecord {
				ok = ddiastRecycleChain(slot.entry)
			} else if kind == ddiastRetirementSnapshot {
				ok = ddiastRecycleSnapshot(slot.entry)
			}
			counter := &ddiastReclaimedRecordUnits
			if kind == ddiastRetirementSnapshot {
				counter = &ddiastReclaimedSnapshotUnits
			}
			if !ok {
				ddiastReclaimLost.Add(1)
				counter = &ddiastReclaimLostRecordUnits
				if kind == ddiastRetirementSnapshot {
					counter = &ddiastReclaimLostSnapshotUnits
				}
			}
			counter.Store(counter.Load() + units)
			consumer++
			state.consumer.Store(consumer)
		}
	}
}

//go:linkname ddiastTestPopRecord github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPopRecord
func ddiastTestPopRecord() uint32 {
	mp, processor := ddiastEnter()
	if mp == nil {
		return 0
	}
	entry := ddiastPopFree(&ddiastFreeRecords)
	if entry != 0 {
		record := (*ddiastRecord)(ddheapunsafe.Pointer(ddiastSlabAddress(entry)))
		record.next.Store(0)
	}
	ddiastLeave(mp, processor)
	return entry
}

//go:linkname ddiastTestPausePop github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPausePop
func ddiastTestPausePop(value uint32) { ddiastSetTestKnob(&ddiastPausePop, ddiastKnobPausePop, value) }

//go:linkname ddiastTestPopPaused github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPopPaused
func ddiastTestPopPaused() bool { return ddiastPopPaused.Load() != 0 }

//go:linkname ddiastTestSnapshotEntry github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSnapshotEntry
func ddiastTestSnapshotEntry(slot uint32) uint32 {
	if slot >= uint32(len(ddiastSnapshotAreas)) {
		return 0
	}
	return uint32(ddiastSnapshotAreas[slot].Load() & ddiastSnapshotEntryMask)
}

//go:linkname ddiastTestPauseReader github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPauseReader
func ddiastTestPauseReader(value uint32) {
	ddiastSetTestKnob(&ddiastPauseReader, ddiastKnobPauseReader, value)
}

//go:linkname ddiastTestReaderPaused github.com/DataDog/dd-iast-go/internal/taint/heapranges.testReaderPaused
func ddiastTestReaderPaused() bool { return ddiastReaderPaused.Load() != 0 }

//go:linkname ddiastTestSkipReaderEpoch github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSkipReaderEpoch
func ddiastTestSkipReaderEpoch(value uint32) {
	ddiastSetTestKnob(&ddiastSkipAnnounce, ddiastKnobSkipAnnounce, value)
}

//go:linkname ddiastTestPausePublish github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPausePublish
func ddiastTestPausePublish(value uint32) {
	ddiastSetTestKnob(&ddiastPausePublish, ddiastKnobPausePublish, value)
}

//go:linkname ddiastTestPublishPaused github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPublishPaused
func ddiastTestPublishPaused() bool { return ddiastPublishPaused.Load() != 0 }

//go:linkname ddiastTestPauseBatch github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPauseBatch
func ddiastTestPauseBatch(value uint32) {
	ddiastSetTestKnob(&ddiastPauseBatch, ddiastKnobPauseBatch, value)
}

//go:linkname ddiastTestBatchPaused github.com/DataDog/dd-iast-go/internal/taint/heapranges.testBatchPaused
func ddiastTestBatchPaused() bool { return ddiastBatchPaused.Load() != 0 }

//go:linkname ddiastTestHoldEpoch github.com/DataDog/dd-iast-go/internal/taint/heapranges.testHoldEpoch
func ddiastTestHoldEpoch() {
	mp, processor := ddiastEnter()
	if mp == nil {
		return
	}
	ddiastHoldStarted.Store(1)
	ddiastWaitPause(&ddiastHoldRelease, true)
	ddiastLeave(mp, processor)
}

//go:linkname ddiastTestHoldStarted github.com/DataDog/dd-iast-go/internal/taint/heapranges.testHoldStarted
func ddiastTestHoldStarted() bool { return ddiastHoldStarted.Load() != 0 }

//go:linkname ddiastTestReleaseHold github.com/DataDog/dd-iast-go/internal/taint/heapranges.testReleaseHold
func ddiastTestReleaseHold() { ddiastHoldRelease.Store(1) }

//go:linkname ddiastPublishSlab github.com/DataDog/dd-iast-go/internal/taint/heapranges.publishSlab
func ddiastPublishSlab(base uintptr) bool {
	if base == 0 || base&63 != 0 {
		return false
	}
	for {
		count := ddiastReadyCount.Load()
		if count >= 2 {
			return false
		}
		if ddiastReadyCount.CompareAndSwap(count, count+1) {
			break
		}
	}
	var index uint32
	for {
		index = ddiastSlabsUsed.Load()
		if index >= ddiastSlabCount {
			ddiastReadyCount.Add(-1)
			return false
		}
		if ddiastSlabsUsed.CompareAndSwap(index, index+1) {
			break
		}
	}
	slab := &ddiastSlabs[index]
	slab.base = base
	for {
		head := ddiastReadyHead.Load()
		slab.next = head
		if ddiastReadyHead.CompareAndSwap(head, index+1) {
			return true
		}
	}
}

//go:linkname ddiastReadySlabs github.com/DataDog/dd-iast-go/internal/taint/heapranges.readySlabs
func ddiastReadySlabs() uint32 { return ddiastReadyCount.Load() }

//go:linkname ddiastTestPublishedReady github.com/DataDog/dd-iast-go/internal/taint/heapranges.testPublishedReady
func ddiastTestPublishedReady() uint32 {
	count := uint32(0)
	for head := ddiastReadyHead.Load(); head != 0 && head <= ddiastSlabCount && count < ddiastSlabCount; head = ddiastSlabs[head-1].next {
		count++
	}
	return count
}

//go:linkname ddiastTakeRefill github.com/DataDog/dd-iast-go/internal/taint/heapranges.takeRefill
func ddiastTakeRefill() bool { return ddiastRefill.Swap(0) != 0 }

//go:linkname ddiastTailUnits github.com/DataDog/dd-iast-go/internal/taint/heapranges.tailUnits
func ddiastTailUnits() uint64 { return ddiastSlabTailLost.Load() }

//go:linkname ddiastTestSlabRemaining github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSlabRemaining
func ddiastTestSlabRemaining() uint32 {
	current := ddiastCurrentSlab.Load()
	if current == 0 || current > ddiastSlabCount {
		return 0
	}
	return ddiastSlabUnits - ddiastSlabs[current-1].bump.Load()
}

//go:linkname ddiastTestSlabBump github.com/DataDog/dd-iast-go/internal/taint/heapranges.testSlabBump
func ddiastTestSlabBump(entry uint32) uint32 {
	if entry == 0 || (entry-1)>>14 >= ddiastSlabCount {
		return ^uint32(0)
	}
	return ddiastSlabs[(entry-1)>>14].bump.Load()
}

//go:linkname ddiastTestAllocateLost github.com/DataDog/dd-iast-go/internal/taint/heapranges.testAllocateLost
func ddiastTestAllocateLost(units uint32) uint32 {
	mp := acquirem()
	entry := ddiastAllocateUnitsWithKnobs(units, ddiastTestKnobs.Load())
	releasem(mp)
	if entry != 0 {
		ddiastTableUnitsLost.Add(int64(units))
	}
	return entry
}

//go:nosplit
func ddiastReserveSlab(slab *ddiastSlab, units uint32, knobs uint32) (uint32, bool, bool) {
	for attempt := 0; attempt < 4; attempt++ {
		start := slab.bump.Load()
		if start > ddiastSlabUnits-units {
			return 0, false, true
		}
		if knobs&ddiastKnobPauseSlab != 0 {
			ddiastKnobWaitSlab()
		}
		if slab.bump.CompareAndSwap(start, start+units) {
			return start, true, false
		}
	}
	return 0, false, false
}

//go:linkname ddiastAllocateUnits github.com/DataDog/dd-iast-go/internal/taint/heapranges.allocateUnits
//go:nosplit
func ddiastAllocateUnits(units uint32) uint32 {
	return ddiastAllocateUnitsWithKnobs(units, 0)
}

//go:nosplit
func ddiastAllocateUnitsWithKnobs(units, knobs uint32) uint32 {
	if units == 0 || units > ddiastSlabUnits {
		return 0
	}
	current := ddiastCurrentSlab.Load()
	if current == ddiastSlabBusy || current > ddiastSlabCount {
		return 0
	}
	if current != 0 {
		start, ok, full := ddiastReserveSlab(&ddiastSlabs[current-1], units, knobs)
		if ok {
			return ((current-1)<<14 | start) + 1
		}
		if !full {
			return 0
		}
	}
	if !ddiastCurrentSlab.CompareAndSwap(current, ddiastSlabBusy) {
		return 0
	}
	head := ddiastReadyHead.Load()
	if head == 0 || head > ddiastSlabCount || !ddiastReadyHead.CompareAndSwap(head, ddiastSlabs[head-1].next) {
		ddiastCurrentSlab.Store(current)
		ddiastRefill.Store(1)
		return 0
	}
	ddiastReadyCount.Add(-1)
	if current != 0 {
		// A late writer must not use a tail that is counted as lost.
		used := ddiastSlabs[current-1].bump.Swap(ddiastSlabUnits)
		if used < ddiastSlabUnits {
			ddiastSlabTailLost.Add(int64(ddiastSlabUnits - used))
		}
	}
	ddiastCurrentSlab.Store(head)
	ddiastRefill.Store(1)
	start, ok, _ := ddiastReserveSlab(&ddiastSlabs[head-1], units, knobs)
	if !ok {
		return 0
	}
	return ((head-1)<<14 | start) + 1
}

//go:linkname ddiastSlabAddress github.com/DataDog/dd-iast-go/internal/taint/heapranges.slabAddress
//go:nosplit
func ddiastSlabAddress(entry uint32) uintptr {
	if entry == 0 {
		return 0
	}
	index := entry - 1
	slab := index >> 14
	if slab >= ddiastSlabCount || slab >= ddiastSlabsUsed.Load() {
		return 0
	}
	descriptor := (*ddiastSlab)(ddheapunsafe.Pointer(uintptr(ddheapunsafe.Pointer(&ddiastSlabs[0])) + uintptr(slab)*ddheapunsafe.Sizeof(ddiastSlab{})))
	return descriptor.base + uintptr(index&(ddiastSlabUnits-1))*64
}

//go:linkname ddiastSetQueue github.com/DataDog/dd-iast-go/internal/taint/heapranges.setQueue
func ddiastSetQueue(index, entry uint32) bool {
	if index >= ddiastSlabCount || entry == 0 {
		return false
	}
	if !ddiastQueues[index].CompareAndSwap(0, entry) {
		return false
	}
	ddiastQueueUnitsAllocated.Add(256)
	return true
}

//go:linkname ddiastQueue github.com/DataDog/dd-iast-go/internal/taint/heapranges.queueEntry
func ddiastQueue(index uint32) uint32 {
	if index >= ddiastSlabCount {
		return 0
	}
	return ddiastQueues[index].Load()
}
