// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"runtime"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// taintedObjects keeps the objects of TestTaintedCount on the heap.
var taintedObjects [][]byte

func TestTaintedCount(t *testing.T) {
	if !executedChild(t) {
		return
	}
	const slot, generation, size = 5, 7, 64
	if !heapranges.StartOwner(slot, generation) || !heapranges.AttachSnapshotArea(slot, generation) {
		t.Fatal("cannot start the owner")
	}
	owner := heapranges.OwnerOf(slot, generation)
	origin := heapranges.Origin(uint64(owner) | 1<<46)
	defer heapranges.SetGoroutineOwner(heapranges.NoOwner)

	object := func() unsafe.Pointer {
		data := make([]byte, size)
		taintedObjects = append(taintedObjects, data)
		return unsafe.Pointer(&data[0]) //nolint:gosec // The pointer and the size describe the slice.
	}
	expect := func(name string, want uint64, operation func()) {
		t.Helper()
		heapranges.TakeOwnerTainted(slot)
		operation()
		if got := heapranges.TakeOwnerTainted(slot); got != want {
			t.Errorf("%s: %d objects counted, want %d", name, got, want)
		}
	}
	apply := func(dst, src unsafe.Pointer) {
		var log heapranges.RangeLog
		log.Record(src, size, 0)
		log.Apply(dst, size, heapranges.Immutable, owner)
	}
	mapRanges := func(dst, src unsafe.Pointer) {
		inputs := []heapranges.Input{{P: src, N: size}}
		segments := []heapranges.Segment{{DstLen: size, SrcLen: size, Flags: heapranges.SegmentExact}}
		heapranges.Map(dst, size, inputs, segments, heapranges.Immutable, owner)
	}

	labelled, clean, copied := object(), object(), object()
	expect("label on a clean object", 1, func() { heapranges.SetLabel(labelled, size, origin, heapranges.Immutable) })
	expect("second label on the same object", 0, func() { heapranges.SetLabel(labelled, 8, origin+1<<46, heapranges.Immutable) })
	expect("copy of taint to a clean object", 1, func() { heapranges.Copy(copied, labelled, size, heapranges.Immutable, owner) })
	expect("copy of a clean source to a clean object", 0, func() { heapranges.Copy(object(), clean, size, heapranges.Immutable, owner) })
	expect("second copy of taint to the same object", 0, func() { heapranges.Copy(copied, labelled, size/2, heapranges.Immutable, owner) })
	expect("clear, then mark", 0, func() {
		heapranges.Clear(copied, size)
		heapranges.Mark(copied, size, heapranges.SQLInjectionMark)
	})
	expect("mark on an object that has taint", 0, func() { heapranges.Mark(labelled, size, heapranges.SQLInjectionMark) })
	expect("label with no source record, in a goroutine of the owner", 1, func() {
		heapranges.SetGoroutineOwner(owner)
		heapranges.SetLabel(object(), size, 0, heapranges.Immutable)
		heapranges.SetGoroutineOwner(heapranges.NoOwner)
	})
	expect("label with no source record, in a goroutine with no owner", 0, func() {
		heapranges.SetLabel(object(), size, 0, heapranges.Immutable)
	})
	expect("label that names no request, in a goroutine of the owner", 0, func() {
		heapranges.SetGoroutineOwner(owner)
		heapranges.SetLabel(object(), 1, 1<<54, heapranges.Private)
		heapranges.SetGoroutineOwner(heapranges.NoOwner)
	})
	expect("write through the range log to a clean object", 1, func() { apply(object(), labelled) })
	expect("write of clean ranges through the range log", 0, func() { apply(object(), clean) })
	expect("write through a mapping to a clean object", 1, func() { mapRanges(object(), labelled) })
	expect("write of clean ranges through a mapping", 0, func() { mapRanges(object(), clean) })

	heapranges.SetLabel(object(), size, origin, heapranges.Immutable)
	heapranges.Copy(object(), labelled, size, heapranges.Immutable, owner)
	if got := heapranges.TakeOwnerTainted(slot); got != 2 {
		t.Errorf("TakeOwnerTainted returned %d, want 2", got)
	}
	if got := heapranges.TakeOwnerTainted(slot); got != 0 {
		t.Errorf("the second TakeOwnerTainted returned %d, want 0", got)
	}
	if got := heapranges.TakeOwnerTainted(heapranges.MaxOwners); got != 0 {
		t.Errorf("TakeOwnerTainted of a slot that does not exist returned %d, want 0", got)
	}

	if !heapranges.EndOwner(slot, generation) {
		t.Fatal("cannot end the owner")
	}
	expect("label and copy for an owner that ended", 0, func() {
		heapranges.SetLabel(object(), size, origin, heapranges.Immutable)
		heapranges.Copy(object(), labelled, size, heapranges.Immutable, owner)
	})

	// The cell keeps the count of a request that ended, until the next request of the slot starts.
	if !heapranges.StartOwner(slot, generation+1) {
		t.Fatal("cannot start the second owner of the slot")
	}
	second := heapranges.Origin(uint64(heapranges.OwnerOf(slot, generation+1)) | 1<<46)
	expect("label for the second owner of the slot", 1, func() { heapranges.SetLabel(object(), size, second, heapranges.Immutable) })
	if heapranges.SetLabel(object(), size, second, heapranges.Immutable) != heapranges.SetComplete {
		t.Fatal("cannot leave a count in the cell of the slot")
	}
	if !heapranges.EndOwner(slot, generation+1) || !heapranges.StartOwner(slot, generation+2) {
		t.Fatal("cannot start the third owner of the slot")
	}
	defer heapranges.EndOwner(slot, generation+2)
	if got := heapranges.TakeOwnerTainted(slot); got != 0 {
		t.Errorf("%d objects counted for the slot after the start of its next owner, want 0", got)
	}
	runtime.KeepAlive(taintedObjects)
}
