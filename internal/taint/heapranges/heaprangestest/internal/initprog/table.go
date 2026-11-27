// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"math"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func exerciseTable() bool {
	if knobs.SetGate == nil || knobs.InitSlabWorker == nil || knobs.AllocateUnits == nil || knobs.BindTable == nil || knobs.SpanRead == nil || knobs.TableBase == nil || knobs.TableEntry == nil {
		return false
	}
	knobs.SetGate(0)
	_, _, ok := knobs.InitSlabWorker(1 << 20)
	if !ok {
		return false
	}
	entry := knobs.AllocateUnits(65)
	if entry == 0 || knobs.TableBase(entry) != 0 || knobs.BindTable(entry, 0) {
		return false
	}
	var wins [2]atomic.Uint32
	var group sync.WaitGroup
	for i := 0; i < 32; i++ {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			base := uintptr(i%2+1) * 0x100000
			if knobs.BindTable(entry, base) {
				wins[i%2].Add(1)
			}
		}(i)
	}
	group.Wait()
	base := uintptr(knobs.TableBase(entry))
	if (base != 0x100000 && base != 0x200000) || wins[base/0x100000-1].Load() != 16 || wins[2-base/0x100000].Load() != 0 {
		return false
	}
	if knobs.TableEntry(entry, 0, 7, true) != 7 || knobs.TableEntry(entry, 1023, 9, true) != 9 || knobs.TableEntry(entry, 1024, 11, true) != 0 {
		return false
	}
	other := uintptr(0x300000) - base
	return knobs.BindTable(entry, base) && !knobs.BindTable(entry, other) &&
		knobs.TableEntry(entry, 0, 0, false) == 7 && knobs.TableEntry(entry, 1023, 0, false) == 9 &&
		knobs.SpanRead(entry) && exerciseEntryState() && exerciseAny()
}

func exerciseAny() bool {
	if knobs.MakeRecord == nil || knobs.RecordDetails == nil || knobs.Snapshot == nil || knobs.CheckEpoch == nil {
		return false
	}
	value := new([65536]byte)
	pointer := unsafe.Pointer(&value[0])
	second := knobs.MakeRecord(32, 10, 0)
	first := knobs.MakeRecord(0, 5, second)
	if first == 0 || second == 0 || !knobs.Snapshot(0, 1, pointer, 64) ||
		!knobs.RecordDetails(first, 1, 7, 0, 2, 0) || !knobs.RecordDetails(second, 1, 7, 0, 2, 32) ||
		!knobs.CompareEntry(pointer, 0, first) || heapranges.Any(pointer, 1) {
		return false
	}
	knobs.SetGate(1)
	var ranges [heapranges.MaxRanges]heapranges.Range
	got := heapranges.Ranges(pointer, 64, ranges[:0])
	if len(got) != 2 || got[0].Off != 0 || got[0].Len != 5 || got[0].Origin != 1 || got[0].Marks != 7 ||
		got[1].Off != 32 || got[1].Len != 10 || got[1].Origin != 1 || got[1].Marks != 7 || &got[0] != &ranges[0] {
		return false
	}
	got = heapranges.Ranges(unsafe.Add(pointer, 3), 31, nil)
	if len(got) != 2 || cap(got) != heapranges.MaxRanges || got[0].Off != 0 || got[0].Len != 2 || got[1].Off != 29 || got[1].Len != 2 {
		return false
	}
	value[40] = 1
	got = heapranges.Ranges(pointer, 64, ranges[:0])
	if len(got) != 2 || got[0].Origin != 1 || got[0].Marks != 7 || got[1].Origin != 0 || got[1].Marks != 0 {
		return false
	}
	got = heapranges.Ranges(unsafe.Add(pointer, 32), 8, ranges[:0])
	if len(got) != 1 || got[0].Origin != 1 || got[0].Marks != 7 {
		return false
	}
	value[40] = 0
	if !heapranges.Any(pointer, 5) || !heapranges.Any(unsafe.Add(pointer, 31), 2) ||
		!heapranges.Any(unsafe.Add(pointer, 40), 2) || heapranges.Any(unsafe.Add(pointer, 5), 27) ||
		heapranges.Any(unsafe.Add(pointer, 42), 1) || !heapranges.MayHaveTaint(unsafe.Add(pointer, 5), 27) ||
		!knobs.CheckEpoch() {
		return false
	}
	var chain uint32
	for i := 0; i < 16; i++ {
		chain = knobs.MakeRecord(128, 1, chain)
		if chain == 0 {
			return false
		}
	}
	if !knobs.CompareEntry(pointer, first, chain) || heapranges.Any(pointer, 1) {
		return false
	}
	extra := knobs.MakeRecord(128, 1, chain)
	if extra == 0 || !knobs.CompareEntry(pointer, chain, extra) || !heapranges.Any(pointer, 1) {
		return false
	}
	if !knobs.CompareEntry(pointer, extra, ^uint32(1)) || heapranges.Any(pointer, 1) || len(heapranges.Ranges(pointer, 1, nil)) != 0 ||
		!knobs.CompareEntry(pointer, ^uint32(1), ^uint32(0)) || !heapranges.Any(pointer, 1) {
		return false
	}
	got = heapranges.Ranges(pointer, 16, ranges[:0])
	if len(got) != 1 || got[0].Off != 0 || got[0].Len != 16 || got[0].Origin != 0 || got[0].Marks != 0 ||
		!knobs.CompareEntry(pointer, ^uint32(0), 0) || heapranges.Any(pointer, 1) {
		return false
	}
	knobs.SetGate(0)
	runtime.KeepAlive(value)
	return true
}

func exerciseEntryState() bool {
	if knobs.CompareEntry == nil || knobs.ReadEntry == nil || knobs.SpanState == nil || knobs.SetGate == nil || knobs.SetProbe == nil {
		return false
	}
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	large := new([65536]byte)
	largePointer := unsafe.Pointer(&large[0])
	if knobs.SpanState(largePointer) != 0 || !knobs.CompareEntry(largePointer, 0, 7) ||
		knobs.SpanState(largePointer) != uint64(7)<<32|2 || knobs.ReadEntry(largePointer) != 7 ||
		knobs.CompareEntry(largePointer, 0, 8) || heapranges.MayHaveTaint(largePointer, 1) {
		return false
	}
	knobs.SetProbe(largePointer, 128)
	if !heapranges.MayHaveTaint(largePointer, 128) || heapranges.MayHaveTaint(largePointer, 129) ||
		heapranges.MayHaveTaint(unsafe.Add(largePointer, 128), 1) {
		return false
	}
	knobs.SetProbe(nil, 0)
	knobs.SetGate(1)
	if !heapranges.MayHaveTaint(largePointer, 1) ||
		!knobs.CompareEntry(largePointer, 7, ^uint32(1)) || heapranges.MayHaveTaint(largePointer, 1) ||
		!knobs.CompareEntry(largePointer, ^uint32(1), ^uint32(0)) || !heapranges.MayHaveTaint(largePointer, 1) {
		return false
	}
	knobs.SetGate(2)
	if heapranges.MayHaveTaint(largePointer, 1) {
		return false
	}
	knobs.SetGate(3)
	if heapranges.MayHaveTaint(largePointer, 1) {
		return false
	}
	knobs.SetGate(0)
	if !knobs.CompareEntry(largePointer, ^uint32(0), 0) || knobs.SpanState(largePointer) != 0 {
		return false
	}
	small := new([256]byte)
	smallPointer := unsafe.Pointer(&small[0])
	var wins atomic.Uint32
	var group sync.WaitGroup
	for i := 0; i < 32; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if knobs.CompareEntry(smallPointer, 0, 7) {
				wins.Add(1)
			}
		}()
	}
	group.Wait()
	state := knobs.SpanState(smallPointer)
	knobs.SetGate(1)
	if wins.Load() != 1 || state == 0 || state&63 != 0 || knobs.ReadEntry(smallPointer) != 7 ||
		!heapranges.MayHaveTaint(smallPointer, 1) || knobs.CompareEntry(smallPointer, 0, 8) ||
		!knobs.CompareEntry(smallPointer, 7, 0) || heapranges.MayHaveTaint(smallPointer, 1) ||
		knobs.SpanState(smallPointer) != state || !knobs.CompareEntry(smallPointer, 0, 9) ||
		knobs.ReadEntry(smallPointer) != 9 || !heapranges.MayHaveTaint(smallPointer, 1) || knobs.SpanState(smallPointer) != state {
		return false
	}
	knobs.SetGate(0)
	runtime.KeepAlive(large)
	runtime.KeepAlive(small)
	return true
}
