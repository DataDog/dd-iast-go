// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"runtime"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func exerciseFullQueue() bool {
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	value := new([65536]byte)
	live := new([65536]byte)
	p, livePtr := unsafe.Pointer(&value[0]), unsafe.Pointer(&live[0])
	defer runtime.KeepAlive(value)
	defer runtime.KeepAlive(live)
	if !heapranges.Set(livePtr, 1, 1, heapranges.Immutable) {
		return false
	}
	liveEntry := knobs.ReadEntry(livePtr)
	if liveEntry == 0 || !heapranges.Set(p, 1, 1, heapranges.Immutable) {
		return false
	}
	lostEntry := knobs.ReadEntry(p)
	entries := make(map[uint32]bool, 1024)
	for i := 0; i < 1024; i++ {
		entry := knobs.MakeRecord(0, 1, 0)
		if entry == 0 || entries[entry] || !knobs.Retire(0, entry, 1) {
			return false
		}
		entries[entry] = true
	}
	heapranges.Clear(p, 1)
	_, _, _, producer, lost := knobs.Retirement(0, 0)
	if knobs.ReadEntry(p) != 0 || producer != 1024 || lost != 1 {
		return false
	}
	other := new([65536]byte)
	q := unsafe.Pointer(&other[0])
	knobs.SetFailures(4)
	if heapranges.Set(q, 1, 1, heapranges.Immutable) || knobs.ReadEntry(q) != 0 {
		return false
	}
	knobs.SetFailures(0)
	_, _, _, producer, lost = knobs.Retirement(0, 0)
	bumps, pops, recycled := knobs.RecordCounts()
	if producer != 1024 || lost != 5 || bumps+pops != recycled+6 || knobs.ReadEntry(livePtr) != liveEntry {
		return false
	}
	runtime.KeepAlive(other)
	knobs.ReclaimRound()
	for i := 0; i < 1024; i++ {
		entry := knobs.PopRecord()
		if entry == lostEntry || !entries[entry] {
			return false
		}
		delete(entries, entry)
	}
	return len(entries) == 0 && knobs.PopRecord() == 0
}

func exerciseUnpublishedPartial() bool {
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	value := new([65536]byte)
	p := unsafe.Pointer(&value[0])
	defer runtime.KeepAlive(value)
	for offset := uintptr(0); offset < 8; offset += 2 {
		if !heapranges.Set(unsafe.Add(p, offset), 1, 1, heapranges.Immutable) {
			return false
		}
	}
	old := knobs.ReadEntry(p)
	knobs.ReclaimRound()
	first := knobs.PopRecord()
	if first == 0 {
		return false
	}
	for knobs.PopRecord() != 0 {
	}
	for knobs.AllocateUnits(1) != 0 {
	}
	if !knobs.Retire(0, first, 1) {
		return false
	}
	knobs.ReclaimRound()
	_, _, _, before, lost := knobs.Retirement(0, 0)
	if lost != 0 || heapranges.Set(unsafe.Add(p, 8), 1, 1, heapranges.Immutable) || knobs.ReadEntry(p) != old {
		return false
	}
	entry, kind, _, after, lost := knobs.Retirement(0, before)
	if entry != first || kind != 1 || after != before+1 || lost != 0 || knobs.PopRecord() != 0 {
		return false
	}
	knobs.ReclaimRound()
	return knobs.PopRecord() == first && knobs.PopRecord() == 0
}

func exerciseUnpublishedCAS() bool {
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	value := new([65536]byte)
	p := unsafe.Pointer(&value[0])
	defer runtime.KeepAlive(value)
	knobs.SetFailures(4)
	defer knobs.SetFailures(0)
	if heapranges.Set(p, 1, 1, heapranges.Immutable) || knobs.ReadEntry(p) != 0 {
		return false
	}
	_, _, _, producer, lost := knobs.Retirement(0, 0)
	if producer != 4 || lost != 0 || knobs.PopRecord() != 0 {
		return false
	}
	entries := make(map[uint32]bool, 4)
	for i := uint32(0); i < producer; i++ {
		entry, kind, _, _, _ := knobs.Retirement(0, i)
		if entry == 0 || kind != 1 || entries[entry] {
			return false
		}
		entries[entry] = true
	}
	knobs.ReclaimRound()
	for i := 0; i < 4; i++ {
		entry := knobs.PopRecord()
		if !entries[entry] {
			return false
		}
		delete(entries, entry)
	}
	return len(entries) == 0 && knobs.PopRecord() == 0
}
