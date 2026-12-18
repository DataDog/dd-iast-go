// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

const sqlMark = heapranges.SQLInjectionMark

var markObjects []*[8]byte

//go:noinline
//go:nocheckptr
func markStackRefused() bool {
	var value [8]byte
	address := uintptr(unsafe.Pointer(&value[0]))                  //nolint:gosec // The call only classifies the local address.
	result := heapranges.Mark(unsafe.Pointer(address), 8, sqlMark) //nolint:gosec,govet // The call only classifies the local address.
	runtime.KeepAlive(&value)
	return !result
}

// markTinyNeighbors returns 2 objects that share 1 allocator block, when the
// allocator gives such a pair.
func markTinyNeighbors() (unsafe.Pointer, unsafe.Pointer) {
	blocks := make(map[uintptr]unsafe.Pointer)
	for range 1024 {
		object := new([8]byte)
		markObjects = append(markObjects, object)
		p := addr(object)
		block := pointerAddress(object) &^ 15
		if other := blocks[block]; other != nil {
			return other, p
		}
		blocks[block] = p
	}
	return nil, nil
}

func raceBuild() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, setting := range info.Settings {
		if setting.Key == "-race" {
			return setting.Value == "true"
		}
	}
	return false
}

func exerciseMark(scenario string) bool {
	if knobs.InitSlabWorker == nil || knobs.SetGate == nil || knobs.CompareEntry == nil || knobs.ReadEntry == nil ||
		knobs.MakeRecord == nil || knobs.RecordDetails == nil || knobs.MarkFailures == nil || knobs.WriteNoEntry == nil {
		return false
	}
	stopCollector()
	if _, _, ok := knobs.InitSlabWorker(2 << 20); !ok {
		return false
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	value := new([65536]byte)
	p := addr(&value[0])
	defer runtime.KeepAlive(value)
	a, b := setOrigin(3, 5, 1), setOrigin(4, 1, 1)
	if !heapranges.StartOwner(3, 5) || !heapranges.StartOwner(4, 1) {
		return false
	}
	var buffer [heapranges.MaxRanges]heapranges.Range
	ranges := func(n uintptr) []heapranges.Range { return heapranges.Ranges(p, n, buffer[:0]) }
	poisoned := func() bool {
		return knobs.ReadEntry(p) == ^uint32(0) && slices.Equal(ranges(8), []heapranges.Range{{Len: 8}}) &&
			knobs.CompareEntry(p, ^uint32(0), 0)
	}
	switch scenario {
	case "ranges":
		if !heapranges.Set(p, 16, a, heapranges.Immutable) || !heapranges.Mark(p, 16, sqlMark) ||
			!slices.Equal(ranges(16), []heapranges.Range{{Len: 16, Origin: a, Marks: sqlMark}}) {
			return false
		}
		if !heapranges.Set(unsafe.Add(p, 32), 16, b, heapranges.Immutable) || !heapranges.Mark(unsafe.Add(p, 36), 4, sqlMark) {
			return false
		}
		want := []heapranges.Range{
			{Len: 16, Origin: a, Marks: sqlMark},
			{Off: 32, Len: 4, Origin: b}, {Off: 36, Len: 4, Origin: b, Marks: sqlMark}, {Off: 40, Len: 8, Origin: b},
		}
		if !slices.Equal(ranges(64), want) {
			return false
		}
		// A package variable keeps the copy on the heap.
		operationObjects = []*[64]byte{new([64]byte)}
		other := addr(operationObjects[0])
		copy(operationObjects[0][:], value[32:48])
		if !heapranges.Copy(other, unsafe.Add(p, 32), 16, heapranges.Immutable, heapranges.OwnerOf(4, 1)) ||
			!slices.Equal(heapranges.Ranges(other, 64, buffer[:0]), []heapranges.Range{
				{Len: 4, Origin: b}, {Off: 4, Len: 4, Origin: b, Marks: sqlMark}, {Off: 8, Len: 8, Origin: b},
			}) {
			return false
		}
		return heapranges.Mark(unsafe.Add(p, 30), 20, sqlMark) &&
			slices.Equal(ranges(64), []heapranges.Range{{Len: 16, Origin: a, Marks: sqlMark}, {Off: 32, Len: 16, Origin: b, Marks: sqlMark}})
	case "neighbors":
		if !heapranges.Set(p, 16, a, heapranges.Immutable) || !heapranges.Mark(p, 8, sqlMark) ||
			!slices.Equal(ranges(16), []heapranges.Range{{Len: 8, Origin: a, Marks: sqlMark}, {Off: 8, Len: 8, Origin: a}}) {
			return false
		}
		first, second := markTinyNeighbors()
		defer runtime.KeepAlive(markObjects)
		if first == nil {
			// The race detector turns off the allocator that shares blocks.
			return raceBuild()
		}
		if !heapranges.Set(first, 8, a, heapranges.Immutable) || !heapranges.Set(second, 8, a, heapranges.Immutable) ||
			!heapranges.Mark(first, 8, sqlMark) {
			return false
		}
		return slices.Equal(heapranges.Ranges(first, 8, buffer[:0]), []heapranges.Range{{Len: 8, Origin: a, Marks: sqlMark}}) &&
			slices.Equal(heapranges.Ranges(second, 8, buffer[:0]), []heapranges.Range{{Len: 8, Origin: a}})
	case "skips":
		entry := knobs.MakeRecord(0, 8, 0)
		if entry == 0 || !knobs.RecordDetails(entry, 0, 0, 0, 0, 0) || !knobs.CompareEntry(p, 0, entry) ||
			heapranges.Mark(p, 8, sqlMark) || !slices.Equal(ranges(8), []heapranges.Range{{Len: 8}}) || !knobs.CompareEntry(p, entry, 0) {
			return false
		}
		if !heapranges.Set(p, 8, a, heapranges.Immutable) || heapranges.Set(unsafe.Add(p, 4), 8, b, heapranges.Immutable) ||
			!heapranges.Mark(p, 12, sqlMark) {
			return false
		}
		want := []heapranges.Range{{Len: 4, Origin: a, Marks: sqlMark}, {Off: 4, Len: 4, Flags: 1}, {Off: 8, Len: 4, Origin: b, Marks: sqlMark}}
		if !slices.Equal(ranges(12), want) {
			return false
		}
		published := knobs.ReadEntry(p)
		return heapranges.Mark(p, 12, sqlMark) && knobs.ReadEntry(p) == published && slices.Equal(ranges(12), want) &&
			!heapranges.Mark(unsafe.Add(p, 4), 4, sqlMark) && knobs.ReadEntry(p) == published
	case "exposed":
		for i := range 8 {
			value[i] = byte(i + 1)
		}
		if !heapranges.AttachSnapshotArea(3, 5) || !heapranges.Set(p, 8, a, heapranges.Exposed) || !heapranges.Mark(unsafe.Add(p, 2), 4, sqlMark) {
			return false
		}
		if !slices.Equal(ranges(8), []heapranges.Range{{Len: 2, Origin: a}, {Off: 2, Len: 4, Origin: a, Marks: sqlMark}, {Off: 6, Len: 2, Origin: a}}) {
			return false
		}
		value[3] ^= 1
		got := ranges(8)
		return len(got) == 3 && got[0] == (heapranges.Range{Len: 2, Origin: a}) && got[1].Off == 2 && got[1].Len == 4 &&
			got[1].Origin == 0 && got[1].Marks == 0 && got[2] == (heapranges.Range{Off: 6, Len: 2, Origin: a})
	case "failure":
		// Only a mark that got no range record is a label that the memory budget dropped.
		drops := heapranges.DroppedWrites()
		if !heapranges.Set(p, 8, a, heapranges.Immutable) {
			return false
		}
		knobs.MarkFailures(2)
		if !heapranges.Mark(p, 8, sqlMark) || !slices.Equal(ranges(8), []heapranges.Range{{Len: 8, Origin: a, Marks: sqlMark}}) {
			return false
		}
		heapranges.Clear(p, 8)
		if !heapranges.Set(p, 8, a, heapranges.Immutable) {
			return false
		}
		knobs.MarkFailures(4)
		failed := !heapranges.Mark(p, 8, sqlMark)
		knobs.MarkFailures(0)
		if !failed || !poisoned() || heapranges.DroppedWrites() != drops {
			return false
		}
		entry, _ := makeRangeChain(64, false, false)
		if entry == 0 || !knobs.CompareEntry(p, 0, entry) || heapranges.Mark(unsafe.Add(p, 3), 1, 4) || !poisoned() ||
			heapranges.DroppedWrites() != drops {
			return false
		}
		// A thread that cannot enter the taint store drops the labels of a labeled object, and counts them.
		knobs.WriteNoEntry(1)
		clean := !heapranges.Mark(p, 8, sqlMark) && knobs.ReadEntry(p) == 0 && heapranges.DroppedWrites() == drops
		knobs.WriteNoEntry(0)
		if !clean || !heapranges.Set(p, 8, a, heapranges.Immutable) {
			return false
		}
		knobs.WriteNoEntry(1)
		failed = !heapranges.Mark(p, 8, sqlMark)
		knobs.WriteNoEntry(0)
		if !failed || !poisoned() || heapranges.DroppedWrites() != drops+1 {
			return false
		}
		if !heapranges.Set(p, 8, a, heapranges.Immutable) {
			return false
		}
		for knobs.MakeRecord(0, 1, 0) != 0 {
		}
		return !heapranges.Mark(p, 8, sqlMark) && poisoned() && heapranges.DroppedWrites() == drops+2
	case "off":
		if heapranges.Mark(p, 8, sqlMark) || knobs.ReadEntry(p) != 0 || !markStackRefused() ||
			!heapranges.Set(p, 8, a, heapranges.Immutable) || heapranges.Mark(p, 8, 0) {
			return false
		}
		published := knobs.ReadEntry(p)
		knobs.SetGate(0)
		marked := heapranges.Mark(p, 8, sqlMark)
		knobs.SetGate(1)
		return !marked && knobs.ReadEntry(p) == published && slices.Equal(ranges(8), []heapranges.Range{{Len: 8, Origin: a}})
	}
	return false
}

// markState gives the origin and the marks of each of the first 48 bytes, or
// false when a range is not one that Mark, Copy and Clear can produce here.
func markState(got []heapranges.Range, a heapranges.Origin) ([48][2]uint64, bool) {
	var state [48][2]uint64
	for _, r := range got {
		if r.Origin != a || r.Flags != 0 || r.Marks&^sqlMark != 0 || uint64(r.Off)+uint64(r.Len) > 48 {
			return state, false
		}
		for i := r.Off; i < r.Off+r.Len; i++ {
			state[i] = [2]uint64{uint64(r.Origin), uint64(r.Marks)}
		}
	}
	return state, true
}

func markUniform(state [][2]uint64, permitted ...[2]uint64) bool {
	for _, item := range state {
		if item != state[0] {
			return false
		}
	}
	return slices.Contains(permitted, state[0])
}

func exerciseConcurrentMark() bool {
	if !heapranges.Enabled() || !heapranges.StartOwner(3, 5) {
		return false
	}
	operationObjects = []*[64]byte{new([64]byte), new([64]byte)}
	target, source := addr(operationObjects[0]), addr(operationObjects[1])
	defer runtime.KeepAlive(operationObjects)
	a := setOrigin(3, 5, 1)
	if !heapranges.Set(source, 16, a, heapranges.Immutable) {
		return false
	}
	plain, marked, none := [2]uint64{uint64(a), 0}, [2]uint64{uint64(a), uint64(sqlMark)}, [2]uint64{}
	valid := func(got []heapranges.Range) bool {
		state, ok := markState(got, a)
		// Mark covers both halves in 1 change, so a second half that still has its label has the marks of the
		// first half.
		return ok && markUniform(state[:16], plain, marked) && markUniform(state[16:32], plain, marked, none) &&
			(state[16] == none || state[16] == state[0]) && markUniform(state[32:], plain, none)
	}
	for range 2000 {
		heapranges.Clear(target, 64)
		if !heapranges.Set(target, 32, a, heapranges.Immutable) {
			return false
		}
		var failed, done atomic.Bool
		var writers, reader sync.WaitGroup
		start := make(chan struct{})
		reader.Add(1)
		go func() {
			defer reader.Done()
			var buf [heapranges.MaxRanges]heapranges.Range
			<-start
			for !done.Load() {
				if !valid(heapranges.Ranges(target, 64, buf[:0])) {
					failed.Store(true)
				}
			}
		}()
		for _, operation := range []func(){
			func() { heapranges.Mark(target, 32, sqlMark) },
			func() { heapranges.Clear(unsafe.Add(target, 16), 16) },
			func() {
				heapranges.Copy(unsafe.Add(target, 32), source, 16, heapranges.Immutable, heapranges.OwnerOf(3, 5))
			},
		} {
			writers.Add(1)
			go func() { defer writers.Done(); <-start; operation() }()
		}
		close(start)
		writers.Wait()
		done.Store(true)
		reader.Wait()
		var buf [heapranges.MaxRanges]heapranges.Range
		want := []heapranges.Range{{Len: 16, Origin: a, Marks: sqlMark}, {Off: 32, Len: 16, Origin: a}}
		if failed.Load() || !slices.Equal(heapranges.Ranges(target, 64, buf[:0]), want) {
			return false
		}
	}
	return true
}
