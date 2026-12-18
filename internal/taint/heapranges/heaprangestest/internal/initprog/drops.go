// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"runtime"
	"slices"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

var (
	dropObjects []*[65536]byte
	dropRunes   *[64]rune
	dropString  string
)

// dropWrites gives the 5 write operations of the taint store, in the order
// Set, Clear, Copy, ApplyRanges, Map. Each one must write at least 1 range on
// its target, from the source for the last 3. Each one reports whether it
// published its ranges.
func dropWrites(source unsafe.Pointer, origin heapranges.Origin, log *heapranges.RangeLog) []func(unsafe.Pointer) bool {
	return []func(unsafe.Pointer) bool{
		func(p unsafe.Pointer) bool { return heapranges.Set(p, 8, origin, heapranges.Immutable) },
		func(p unsafe.Pointer) bool {
			heapranges.Clear(unsafe.Add(p, 3), 2)
			return knobs.ReadEntry(p) != ^uint32(0)
		},
		func(p unsafe.Pointer) bool {
			return heapranges.Copy(p, source, 8, heapranges.Immutable, heapranges.NoOwner)
		},
		func(p unsafe.Pointer) bool { return log.Apply(p, 8, heapranges.Immutable, heapranges.NoOwner) },
		func(p unsafe.Pointer) bool {
			inputs := []heapranges.Input{{P: source, N: 8}}
			segments := []heapranges.Segment{{DstLen: 8, SrcLen: 8, Flags: heapranges.SegmentExact}}
			return heapranges.Map(p, 8, inputs, segments, heapranges.Immutable, heapranges.NoOwner)
		},
	}
}

func exerciseDrops(scenario string) bool {
	if knobs.InitSlabWorker == nil || knobs.SetGate == nil || knobs.CompareEntry == nil || knobs.ReadEntry == nil ||
		knobs.MakeRecord == nil || knobs.CopyFailures == nil || knobs.WriteNoEntry == nil {
		return false
	}
	stopCollector()
	if _, _, ok := knobs.InitSlabWorker(2 << 20); !ok {
		return false
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	a, b := setOrigin(3, 5, 1), setOrigin(4, 1, 1)
	if !heapranges.StartOwner(3, 5) || !heapranges.StartOwner(4, 1) {
		return false
	}
	// Each object has its own span, so the poison of one object does not reach another.
	dropObjects = make([]*[65536]byte, 6)
	defer runtime.KeepAlive(dropObjects)
	for i := range dropObjects {
		dropObjects[i] = new([65536]byte)
	}
	source := addr(dropObjects[5])
	if !heapranges.Set(source, 8, b, heapranges.Immutable) {
		return false
	}
	var log heapranges.RangeLog
	log.Record(source, 8, 0)
	writes := dropWrites(source, b, &log)
	target := func(i int) unsafe.Pointer { return addr(dropObjects[i]) }
	label := func() bool {
		for i := range writes {
			if !heapranges.Set(target(i), 8, a, heapranges.Immutable) {
				return false
			}
		}
		return true
	}
	var buffer [heapranges.MaxRanges]heapranges.Range
	poisoned := func(p unsafe.Pointer) bool {
		return knobs.ReadEntry(p) == ^uint32(0) && slices.Equal(heapranges.Ranges(p, 8, buffer[:0]), []heapranges.Range{{Len: 8}})
	}
	counted := func(i int, count uint64) bool {
		drops := heapranges.DroppedWrites()
		return !writes[i](target(i)) && heapranges.DroppedWrites() == drops+count
	}
	switch scenario {
	case "records":
		if !label() {
			return false
		}
		// Set has its own test: with no free record it counts a label that it does not publish, and it poisons
		// only an object that has a conflict.
		for knobs.MakeRecord(0, 1, 0) != 0 {
		}
		for i := 1; i < len(writes); i++ {
			if !counted(i, 1) || !poisoned(target(i)) {
				return false
			}
		}
		return true
	case "no-processor":
		if !label() {
			return false
		}
		for i := range writes {
			knobs.WriteNoEntry(1)
			ok := counted(i, 1)
			knobs.WriteNoEntry(0)
			if !ok || !poisoned(target(i)) {
				return false
			}
		}
		return true
	case "unlabeled":
		// Copy, ApplyRanges and Map poison a destination that has no label, and they count nothing.
		for i := 2; i < len(writes); i++ {
			knobs.WriteNoEntry(1)
			ok := counted(i, 0)
			knobs.WriteNoEntry(0)
			if !ok || !poisoned(target(i)) {
				return false
			}
		}
		dropRunes = new([64]rune)
		defer runtime.KeepAlive(dropRunes)
		for i := range dropRunes {
			dropRunes[i] = 'a'
		}
		runes := addr(dropRunes)
		if !heapranges.Set(runes, 256, a, heapranges.Immutable) {
			return false
		}
		// The conversion must reach the taint store: with a processor, the string gets the label of the runes.
		dropString = string(dropRunes[:])
		labeled := heapranges.Ranges(unsafe.Pointer(unsafe.StringData(dropString)), 64, buffer[:0]) //nolint:gosec // The package variable keeps the string live.
		if len(labeled) != 1 || labeled[0].Len != 64 || labeled[0].Origin != a {
			return false
		}
		drops := heapranges.DroppedWrites()
		knobs.WriteNoEntry(1)
		dropString = string(dropRunes[:])
		knobs.WriteNoEntry(0)
		converted := unsafe.Pointer(unsafe.StringData(dropString)) //nolint:gosec // The package variable keeps the string live.
		return knobs.ReadEntry(converted) == ^uint32(0) && heapranges.DroppedWrites() == drops
	case "other-causes":
		// 4 lost publish attempts poison the object. The memory limit is not the cause, so they count nothing.
		if !heapranges.Set(target(2), 8, a, heapranges.Immutable) {
			return false
		}
		knobs.CopyFailures(4)
		ok := counted(2, 0)
		knobs.CopyFailures(0)
		if !ok || !poisoned(target(2)) {
			return false
		}
		// The object has 64 ranges, which is the limit. One more range does not fit: the store keeps the first 63
		// ranges and gives the rest of the object the unknown origin. It counts nothing.
		entry, want := makeRangeChain(64, false, false)
		if entry == 0 || !knobs.CompareEntry(target(3), 0, entry) {
			return false
		}
		want[63] = heapranges.Range{Off: want[63].Off, Len: 65536 - want[63].Off, Origin: 1 << 54, Flags: 2}
		drops := heapranges.DroppedWrites()
		heapranges.Copy(unsafe.Add(target(3), 300), source, 8, heapranges.Immutable, heapranges.NoOwner)
		return slices.Equal(heapranges.Ranges(target(3), 65536, buffer[:0]), want) && heapranges.DroppedWrites() == drops
	case "off":
		if !label() {
			return false
		}
		var entries [5]uint32
		for i := range writes {
			entries[i] = knobs.ReadEntry(target(i))
		}
		// With the gate open, each one of these operations counts 1 drop.
		knobs.WriteNoEntry(1)
		knobs.SetGate(0)
		drops := heapranges.DroppedWrites()
		for i := range writes {
			writes[i](target(i))
		}
		unchanged := heapranges.DroppedWrites() == drops
		knobs.SetGate(1)
		knobs.WriteNoEntry(0)
		for i := range writes {
			unchanged = unchanged && knobs.ReadEntry(target(i)) == entries[i]
		}
		return unchanged
	}
	return false
}
