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
	"sync"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func setOrigin(slot, generation, source uint64) heapranges.Origin {
	return heapranges.Origin(generation | slot<<40 | source<<46)
}

//go:noinline
//go:nocheckptr
func setLabelStackRefused(origin heapranges.Origin) bool {
	var value [8]byte
	address := uintptr(unsafe.Pointer(&value[0]))                                                             //nolint:gosec // The call only classifies the local address.
	result := heapranges.SetLabel(unsafe.Pointer(address), uintptr(len(value)), origin, heapranges.Immutable) //nolint:gosec,govet // The call only classifies the local address.
	runtime.KeepAlive(&value)
	return result == heapranges.SetNothing
}

//go:nocheckptr
func invalidPointerRefused(origin heapranges.Origin) bool {
	return heapranges.SetLabel(unsafe.Pointer(uintptr(1)), 8, origin, heapranges.Immutable) == heapranges.SetNothing //nolint:gosec,govet // The address is classified without dereferencing it.
}

func exerciseSet(scenario string) bool {
	if knobs.InitSlabWorker == nil || knobs.SetGate == nil || knobs.CompareEntry == nil || knobs.ReadEntry == nil ||
		knobs.MakeRecord == nil || knobs.RecordDetails == nil || knobs.SetFailures == nil || knobs.SnapshotsOff == nil ||
		knobs.StoreSnapshot == nil {
		return false
	}
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(2 << 20); !ok {
		return false
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	value := new([65536]byte)
	p := addr(&value[0])
	defer runtime.KeepAlive(value)
	a, b := setOrigin(3, 5, 1), setOrigin(4, 1, 1)
	if scenario == "no-snapshot" || scenario == "exposed-cc" {
		knobs.SnapshotsOff(1)
		defer knobs.SnapshotsOff(0)
	}
	if scenario != "unregistered" && !heapranges.StartOwner(3, 5) {
		return false
	}
	if !heapranges.StartOwner(4, 1) {
		return false
	}
	var buffer [heapranges.MaxRanges]heapranges.Range
	ranges := func(n uintptr) []heapranges.Range { return heapranges.Ranges(p, n, buffer[:0]) }
	switch scenario {
	case "label-result":
		knobs.SetGate(0)
		if heapranges.SetLabel(p, 8, a, heapranges.Immutable) != heapranges.SetNothing {
			return false
		}
		knobs.SetGate(1)
		constant := unsafe.Pointer(unsafe.StringData("constant")) //nolint:gosec // The test reads static string data.
		if heapranges.SetLabel(constant, 8, a, heapranges.Immutable) != heapranges.SetNothing ||
			!invalidPointerRefused(a) ||
			!setLabelStackRefused(a) || heapranges.SetLabel(p, 8, a, heapranges.Immutable) != heapranges.SetComplete ||
			heapranges.SetLabel(unsafe.Add(p, 4), 8, b, heapranges.Immutable) != heapranges.SetPartial {
			return false
		}
		return slices.Equal(ranges(12), []heapranges.Range{{Len: 4, Origin: a}, {Off: 4, Len: 4, Flags: 1}, {Off: 8, Len: 4, Origin: b}})
	case "sensitive-conflict":
		if !heapranges.Set(p, 8, a, heapranges.Immutable) || heapranges.Set(p, 8, b|1<<54, heapranges.Immutable) {
			return false
		}
		return slices.Equal(ranges(8), []heapranges.Range{{Len: 8, Origin: 1 << 54, Flags: 1}})
	case "sensitive-no-snapshot":
		return !heapranges.Set(p, 8, a|1<<54, heapranges.Exposed) &&
			slices.Equal(ranges(8), []heapranges.Range{{Len: 8, Origin: 1 << 54}})
	case "sensitive-unknown", "sensitive-existing-conflict":
		flags := uint8(0)
		if scenario == "sensitive-existing-conflict" {
			flags = 1
		}
		entry := knobs.MakeRecord(0, 8, 0)
		return entry != 0 && knobs.RecordDetails(entry, 0, 0, flags, 0, 0) && knobs.CompareEntry(p, 0, entry) &&
			!heapranges.Set(p, 8, a|1<<54, heapranges.Immutable) &&
			slices.Equal(ranges(8), []heapranges.Range{{Len: 8, Origin: 1 << 54, Flags: flags}})
	case "unregistered":
		return heapranges.Set(p, 8, a, heapranges.Immutable) && heapranges.Set(p, 8, b, heapranges.Immutable) &&
			slices.Equal(ranges(8), []heapranges.Range{{Len: 8, Origin: b}})
	case "live", "reverse", "absorbing", "no-snapshot":
		if scenario == "reverse" {
			if !heapranges.Set(unsafe.Add(p, 4), 8, b, heapranges.Immutable) || heapranges.Set(p, 8, a, heapranges.Immutable) {
				return false
			}
		} else if !heapranges.Set(p, 8, a, heapranges.Immutable) || heapranges.Set(unsafe.Add(p, 4), 8, b, heapranges.Immutable) {
			return false
		}
		want := []heapranges.Range{{Len: 4, Origin: a}, {Off: 4, Len: 4, Flags: 1}, {Off: 8, Len: 4, Origin: b}}
		if !slices.Equal(ranges(12), want) {
			return false
		}
		if scenario == "no-snapshot" {
			if !heapranges.EndOwner(3, 5) || !heapranges.Set(p, 4, b, heapranges.Immutable) {
				return false
			}
			return slices.Equal(ranges(12), []heapranges.Range{{Len: 4, Origin: b}, {Off: 4, Len: 4, Flags: 1}, {Off: 8, Len: 4, Origin: b}})
		}
		if scenario == "absorbing" {
			c := setOrigin(6, 1, 1)
			if !heapranges.StartOwner(6, 1) || heapranges.Set(unsafe.Add(p, 4), 4, c, heapranges.Immutable) ||
				heapranges.Set(unsafe.Add(p, 4), 4, a, heapranges.Immutable) || !heapranges.EndOwner(3, 5) ||
				!heapranges.EndOwner(4, 1) || heapranges.Set(unsafe.Add(p, 4), 4, c, heapranges.Immutable) {
				return false
			}
			return slices.Equal(ranges(12), want)
		}
		return true
	case "ended":
		return heapranges.Set(p, 8, a, heapranges.Immutable) && heapranges.EndOwner(3, 5) &&
			heapranges.Set(p, 8, b, heapranges.Immutable) && slices.Equal(ranges(8), []heapranges.Range{{Len: 8, Origin: b}})
	case "reused":
		next := setOrigin(3, 6, 2)
		return heapranges.Set(p, 8, a, heapranges.Immutable) && heapranges.EndOwner(3, 5) && heapranges.StartOwner(3, 6) &&
			heapranges.Set(p, 8, next, heapranges.Immutable) && slices.Equal(ranges(8), []heapranges.Range{{Len: 8, Origin: next}})
	case "relabel-exposed-path":
		result := new([65537]byte)
		defer runtime.KeepAlive(result)
		dst := addr(&result[0])
		next := setOrigin(3, 5, 2)
		if !heapranges.AttachSnapshotArea(3, 5) || !heapranges.Set(p, 8, a, heapranges.Exposed) ||
			!heapranges.Copy(dst, p, 8, heapranges.Immutable, heapranges.OwnerOf(3, 5)) ||
			!heapranges.Set(dst, 8, next, heapranges.Immutable) {
			return false
		}
		if !slices.Equal(heapranges.Ranges(dst, 8, buffer[:0]), []heapranges.Range{{Len: 8, Origin: next, Flags: 2}}) {
			return false
		}
		knobs.SnapshotsOff(1)
		if !slices.Equal(heapranges.Ranges(dst, 8, buffer[:0]), []heapranges.Range{{Len: 8, Flags: 2}}) {
			return false
		}
		knobs.SnapshotsOff(0)
		return !heapranges.Set(dst, 8, b, heapranges.Immutable) &&
			slices.Equal(heapranges.Ranges(dst, 8, buffer[:0]), []heapranges.Range{{Len: 8, Flags: 3}})
	case "same":
		next := setOrigin(3, 5, 2)
		return heapranges.Set(p, 8, a, heapranges.Immutable) && heapranges.Set(p, 8, next, heapranges.Immutable) &&
			slices.Equal(ranges(8), []heapranges.Range{{Len: 8, Origin: next}})
	case "unknown":
		entry := knobs.MakeRecord(0, 8, 0)
		return entry != 0 && knobs.RecordDetails(entry, 0, 0, 0, 0, 0) && knobs.CompareEntry(p, 0, entry) &&
			!heapranges.Set(p, 8, a, heapranges.Immutable) && slices.Equal(ranges(8), []heapranges.Range{{Len: 8}})
	case "exposed-cc":
		if !heapranges.AttachSnapshotArea(3, 5) {
			return false
		}
		if offset, ok := knobs.StoreSnapshot(3, 5, p, 8); !ok || offset != 0 {
			return false
		}
		if !heapranges.Set(p, 8, a, heapranges.Exposed) || !slices.Equal(ranges(8), []heapranges.Range{{Len: 8}}) {
			return false
		}
		knobs.SnapshotsOff(0)
		if !slices.Equal(ranges(8), []heapranges.Range{{Len: 8}}) {
			return false
		}
		heapranges.Clear(unsafe.Add(p, 2), 2)
		return slices.Equal(ranges(8), []heapranges.Range{{Len: 2}, {Off: 4, Len: 4}})
	case "exposed":
		for i := 0; i < 8; i++ {
			value[i] = byte(i + 1)
		}
		if !heapranges.AttachSnapshotArea(3, 5) || !heapranges.Set(p, 8, a, heapranges.Exposed) ||
			!slices.Equal(ranges(8), []heapranges.Range{{Len: 8, Origin: a}}) {
			return false
		}
		value[7] ^= 1
		if !slices.Equal(ranges(4), []heapranges.Range{{Len: 4, Origin: a}}) || !slices.Equal(ranges(8), []heapranges.Range{{Len: 8}}) {
			return false
		}
		return heapranges.EndOwner(3, 5) && slices.Equal(ranges(4), []heapranges.Range{{Len: 4}})
	case "drop-on-failure":
		if !heapranges.Set(p, 8, a, heapranges.Immutable) {
			return false
		}
		knobs.SetFailures(4)
		defer knobs.SetFailures(0)
		next := setOrigin(3, 5, 2)
		return !heapranges.Set(p, 8, next, heapranges.Immutable) &&
			slices.Equal(ranges(8), []heapranges.Range{{Len: 8, Origin: a}})
	case "limit":
		entry, _ := makeRangeChain(64, false, false)
		if entry == 0 || !knobs.CompareEntry(p, 0, entry) || !heapranges.Set(unsafe.Add(p, 3), 1, b, heapranges.Immutable) {
			return false
		}
		got := ranges(uintptr(len(value)))
		return len(got) == 64 && got[0].Off == 2 && got[0].Len == 1 && got[0].Origin == 1 &&
			got[1].Off == 3 && got[1].Len == 1 && got[1].Origin == b && got[63].Off == 250 &&
			got[63].Len == 65536-250 && got[63].Origin == 1<<54
	case "model":
		var origins [32]heapranges.Origin
		var conflicts [32]bool
		random := modelRand(12345)
		for i := 0; i < 200; i++ {
			start := random.Intn(len(origins))
			end := start + 1 + random.Intn(len(origins)-start)
			next := a
			if random.Intn(2) != 0 {
				next = b
			}
			want := true
			for j := start; j < end; j++ {
				if conflicts[j] {
					want = false
				} else if origins[j] != 0 && origins[j] != next {
					origins[j], conflicts[j], want = 0, true, false
				} else {
					origins[j] = next
				}
			}
			if heapranges.Set(unsafe.Add(p, start), uintptr(end-start), next, heapranges.Immutable) != want {
				return false
			}
			for j := range origins {
				got := heapranges.Ranges(unsafe.Add(p, j), 1, buffer[:0])
				if origins[j] == 0 && !conflicts[j] {
					if len(got) != 0 {
						return false
					}
				} else if len(got) != 1 || got[0].Len != 1 || got[0].Origin != origins[j] || (got[0].Flags == 1) != conflicts[j] {
					return false
				}
			}
		}
		return true
	case "pool-empty", "cas-failed":
		if !heapranges.Set(p, 8, a, heapranges.Immutable) {
			return false
		}
		if scenario == "pool-empty" {
			for knobs.MakeRecord(0, 1, 0) != 0 {
			}
		} else {
			knobs.SetFailures(4)
			defer knobs.SetFailures(0)
		}
		return !heapranges.Set(p, 8, b, heapranges.Immutable) && knobs.ReadEntry(p) == ^uint32(0) &&
			slices.Equal(ranges(8), []heapranges.Range{{Len: 8}})
	case "end-race":
		if !heapranges.EndOwner(3, 5) {
			return false
		}
		for generation := uint64(6); generation < 1006; generation++ {
			origin := setOrigin(3, generation, 1)
			if !heapranges.StartOwner(3, generation) || !heapranges.Set(p, 8, origin, heapranges.Immutable) {
				return false
			}
			var group sync.WaitGroup
			start := make(chan struct{})
			group.Add(2)
			go func() { defer group.Done(); <-start; heapranges.EndOwner(3, generation) }()
			go func() { defer group.Done(); <-start; heapranges.Set(p, 8, b, heapranges.Immutable) }()
			close(start)
			group.Wait()
			got := ranges(8)
			if len(got) != 1 || got[0].Len != 8 || (got[0].Origin != b && (got[0].Origin != 0 || got[0].Flags != 1)) {
				return false
			}
			entry := knobs.ReadEntry(p)
			if entry == 0 || !knobs.CompareEntry(p, entry, 0) {
				return false
			}
		}
		return true
	}
	return false
}
