// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"math"
	"runtime"
	"runtime/debug"
	"slices"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

//go:noinline
func recordStack(log *heapranges.RangeLog) {
	var value [64]byte
	log.Record(unsafe.Pointer(&value[0]), 64, 0) //nolint:gosec // The test needs a stack address without changing its lifetime.
}

//go:noinline
func applyStack(log *heapranges.RangeLog, self heapranges.Owner) bool {
	var value [64]byte
	return log.Apply(unsafe.Pointer(&value[0]), 64, heapranges.Exposed, self) //nolint:gosec // The test needs a stack address without changing its lifetime.
}

func exerciseRangeLog(scenario string) bool {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if knobs.InitSlabWorker == nil || knobs.SetGate == nil || knobs.MakeRecord == nil || knobs.RecordDetails == nil ||
		knobs.CompareEntry == nil || knobs.ReadEntry == nil || knobs.PoisonEntry == nil || knobs.StoreSnapshot == nil {
		return false
	}
	if _, _, ok := knobs.InitSlabWorker(4 << 20); !ok {
		return false
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	if !heapranges.StartOwner(3, 5) || !heapranges.StartOwner(4, 1) || !heapranges.AttachSnapshotArea(3, 5) {
		return false
	}
	self := heapranges.OwnerOf(3, 5)
	a, a2 := setOrigin(3, 5, 1), setOrigin(3, 5, 2)
	var log heapranges.RangeLog
	var kept [][]byte
	defer runtime.KeepAlive(&kept)
	seed := byte(1)
	piece := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = seed
			seed += 3
		}
		kept = append(kept, b)
		return b
	}
	start := func(b []byte) unsafe.Pointer { return addr(&b[0]) }
	label := func(n int, origin heapranges.Origin, kind heapranges.Kind) []byte {
		b := piece(n)
		if !heapranges.Set(start(b), uintptr(n), origin, kind) {
			return nil
		}
		return b
	}
	var result []byte
	read := func(b []byte, at uint32) {
		copy(result[at:], b)
		log.Record(start(b), uintptr(len(b)), uint64(at))
	}
	var buf [heapranges.MaxRanges]heapranges.Range
	apply := func() ([]heapranges.Range, bool) {
		ok := log.Apply(start(result), uintptr(len(result)), heapranges.Exposed, self)
		return heapranges.Ranges(start(result), uintptr(len(result)), buf[:0]), ok
	}
	cursor := func() uint32 {
		offset, ok := knobs.StoreSnapshot(3, 5, start(result), 1)
		if !ok {
			return ^uint32(0)
		}
		return offset
	}
	switch scenario {
	case "offsets":
		first := piece(512)
		entry := knobs.MakeRecord(0, 512, 0)
		second, third := label(768, a2, heapranges.Immutable), label(768, setOrigin(3, 5, 3), heapranges.Immutable)
		if entry == 0 || !knobs.RecordDetails(entry, uint64(a), 3, 0, 0, 0) || !knobs.CompareEntry(start(first), 0, entry) || second == nil || third == nil {
			return false
		}
		result = make([]byte, 2048)
		read(first, 0)
		read(second, 512)
		read(third, 1280)
		got, ok := apply()
		return ok && slices.Equal(got, []heapranges.Range{{Len: 512, Origin: a, Marks: 3}, {Off: 512, Len: 768, Origin: a2}, {Off: 1280, Len: 768, Origin: setOrigin(3, 5, 3)}})
	case "contiguous":
		source := label(4480, a, heapranges.Exposed)
		if source == nil {
			return false
		}
		result = make([]byte, 4480)
		for i := uint32(0); i < 70; i++ {
			read(source[i*64:(i+1)*64], i*64)
		}
		got, ok := apply()
		return ok && slices.Equal(got, []heapranges.Range{{Len: 4480, Origin: a, Flags: 2}}) && cursor() == 4480
	case "alternating-35", "alternating-70":
		labelled := uint32(35)
		if scenario == "alternating-70" {
			labelled = 70
		}
		result = make([]byte, labelled*128)
		var want []heapranges.Range
		for i := uint32(0); i < labelled; i++ {
			source := label(64, a, heapranges.Immutable)
			if source == nil {
				return false
			}
			read(source, i*128)
			read(piece(64), i*128+64)
			if i < 63 {
				want = append(want, heapranges.Range{Off: i * 128, Len: 64, Origin: a})
			}
		}
		if labelled > 63 {
			want = append(want, heapranges.Range{Off: 63 * 128, Len: (labelled - 63) * 128, Origin: 1 << 54, Flags: 2})
		}
		got, ok := apply()
		return ok && slices.Equal(got, want)
	case "separate":
		// Snapshots that are not contiguous in read order: 65 ranges that merged would be 1 range with no unknown tail.
		var sources [65][]byte
		for i := len(sources) - 1; i >= 0; i-- {
			if sources[i] = label(64, a, heapranges.Exposed); sources[i] == nil {
				return false
			}
		}
		result = make([]byte, 65*64)
		for i := uint32(0); i < 65; i++ {
			read(sources[i], i*64)
		}
		got, ok := apply()
		if !ok || !slices.Equal(got, []heapranges.Range{{Len: 63 * 64, Origin: a, Flags: 2}, {Off: 63 * 64, Len: 128, Origin: 1 << 54, Flags: 2}}) {
			return false
		}
		log.Reset()
		result = make([]byte, 128)
		first, second := label(64, a, heapranges.Immutable), label(64, a2, heapranges.Immutable)
		if first == nil || second == nil {
			return false
		}
		read(first, 0)
		read(second, 64)
		got, ok = apply()
		if !ok || !slices.Equal(got, []heapranges.Range{{Len: 64, Origin: a}, {Off: 64, Len: 64, Origin: a2}}) {
			return false
		}
		log.Reset()
		result = make([]byte, 128)
		first, second = label(64, a, heapranges.Exposed), label(64, a, heapranges.Immutable)
		if first == nil || second == nil {
			return false
		}
		read(first, 0)
		read(second, 64)
		got, ok = apply()
		return ok && slices.Equal(got, []heapranges.Range{{Len: 64, Origin: a, Flags: 2}, {Off: 64, Len: 64, Origin: a}})
	case "kinds":
		immutable, private := label(64, a, heapranges.Immutable), label(64, a2, heapranges.Private)
		if immutable == nil || private == nil {
			return false
		}
		result = make([]byte, 128)
		read(immutable, 0)
		read(private, 64)
		got, ok := apply()
		if !ok || !slices.Equal(got, []heapranges.Range{{Len: 64, Origin: a}, {Off: 64, Len: 64, Origin: a2}}) || cursor() != 128 {
			return false
		}
		result[3] ^= 1
		return slices.Equal(heapranges.Ranges(start(result), 128, buf[:0]), []heapranges.Range{{Len: 64}, {Off: 64, Len: 64, Origin: a2}})
	case "snapshot-reference":
		first, second := label(64, a, heapranges.Exposed), label(64, a2, heapranges.Exposed)
		if first == nil || second == nil {
			return false
		}
		result = make([]byte, 128)
		read(first, 0)
		read(second, 64)
		got, ok := apply()
		if !ok || !slices.Equal(got, []heapranges.Range{{Len: 64, Origin: a, Flags: 2}, {Off: 64, Len: 64, Origin: a2, Flags: 2}}) || cursor() != 128 {
			return false
		}
		result[3] ^= 1
		return slices.Equal(heapranges.Ranges(start(result), 128, buf[:0]), []heapranges.Range{{Len: 64, Flags: 2}, {Off: 64, Len: 64, Origin: a2, Flags: 2}})
	case "foreign":
		if !heapranges.StartOwner(6, 1) {
			return false
		}
		other, ended, unknown := label(64, setOrigin(4, 1, 2)|1<<54, heapranges.Immutable), label(64, setOrigin(6, 1, 1), heapranges.Immutable), piece(64)
		entry := knobs.MakeRecord(0, 64, 0)
		if other == nil || ended == nil || entry == 0 || !knobs.RecordDetails(entry, 1<<54, 0, 0, 0, 0) || !knobs.CompareEntry(start(unknown), 0, entry) {
			return false
		}
		result = make([]byte, 192)
		read(other, 0)
		read(ended, 64)
		read(unknown, 128)
		if !heapranges.EndOwner(6, 1) {
			return false
		}
		got, ok := apply()
		return ok && slices.Equal(got, []heapranges.Range{{Len: 64, Origin: 1 << 54}, {Off: 64, Len: 64}, {Off: 128, Len: 64, Origin: 1 << 54}})
	case "limit":
		result = make([]byte, 70*64)
		var want []heapranges.Range
		for i := uint32(0); i < 70; i++ {
			origin := setOrigin(3, 5, uint64(i+1))
			source := label(64, origin, heapranges.Immutable)
			if source == nil {
				return false
			}
			read(source, i*64)
			if i < 63 {
				want = append(want, heapranges.Range{Off: i * 64, Len: 64, Origin: origin})
			}
		}
		want = append(want, heapranges.Range{Off: 63 * 64, Len: 7 * 64, Origin: 1 << 54, Flags: 2})
		got, ok := apply()
		return ok && slices.Equal(got, want)
	case "poison-source":
		// The source has its own size class: poison on a span with no table covers the whole span.
		source := piece(256)
		if _, _, ok := knobs.PoisonEntry(start(source)); !ok {
			return false
		}
		result = make([]byte, 64)
		read(source[:64], 0)
		got, ok := apply()
		return ok && slices.Equal(got, []heapranges.Range{{Len: 64, Origin: 1 << 54, Flags: 2}})
	case "pool-empty":
		source := label(64, a, heapranges.Immutable)
		if source == nil {
			return false
		}
		result = make([]byte, 64)
		read(source, 0)
		for knobs.MakeRecord(0, 1, 0) != 0 {
		}
		_, ok := apply()
		return !ok && knobs.ReadEntry(start(result)) == ^uint32(0)
	case "nothing":
		source := label(64, a, heapranges.Immutable)
		if source == nil {
			return false
		}
		result = make([]byte, 64)
		recordStack(&log)
		log.Record(start(source), 0, 0)
		if got, ok := apply(); !ok || len(got) != 0 || applyStack(&log, self) || !log.Apply(start(result), 0, heapranges.Exposed, self) {
			return false
		}
		knobs.SetGate(0)
		log.Record(start(source), 64, 0)
		refused := !log.Apply(start(result), 64, heapranges.Exposed, self)
		knobs.SetGate(1)
		if got, ok := apply(); !refused || !ok || len(got) != 0 {
			return false
		}
		log.Record(start(source), 20, 1<<32-10)
		read(source, 0)
		if got, ok := apply(); !ok || len(got) != 0 || log.Apply(start(result), 1<<32, heapranges.Exposed, self) {
			return false
		}
		log.Reset()
		read(source, 0)
		got, ok := apply()
		return ok && slices.Equal(got, []heapranges.Range{{Len: 64, Origin: a}})
	}
	return false
}
