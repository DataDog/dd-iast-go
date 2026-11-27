// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"fmt"
	"math"
	"runtime"
	"runtime/debug"
	"time"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func prepareReuse() (map[uintptr]bool, []*[64]byte, bool) {
	dead := make(map[uintptr]bool)
	live := make([]*[64]byte, 0, 256)
	for i := 0; i < 1024; i++ {
		value := new([64]byte)
		value[0] = 1
		p := unsafe.Pointer(value)
		entry := knobs.MakeRecord(0, 1, 0)
		if entry == 0 || !knobs.CompareEntry(p, 0, entry) {
			return nil, nil, false
		}
		if i%4 == 0 {
			live = append(live, value)
		} else {
			dead[uintptr(p)] = true
		}
	}
	return dead, live, true
}

func exerciseFreegc(mode string) string {
	if knobs.FreegcEnabled == nil || !knobs.FreegcEnabled() || knobs.Freegc == nil || knobs.InitSlabWorker == nil ||
		knobs.SetGate == nil || knobs.MakeRecord == nil || knobs.CompareEntry == nil || knobs.ReadEntry == nil ||
		knobs.ClearHooksOff == nil || knobs.ClearHookCounts == nil {
		return "runtime freegc is unavailable"
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(16 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	if mode == "refused" {
		return exerciseRefusedFreegc()
	}
	disabled := mode == "disabled"
	if disabled {
		knobs.ClearHooksOff(2)
		defer knobs.ClearHooksOff(0)
	}
	value := new([64]byte)
	address := uintptr(unsafe.Pointer(value))
	if !heapranges.Set(unsafe.Pointer(value), 64, 1, heapranges.Immutable) {
		return "could not label object"
	}
	entry := knobs.ReadEntry(unsafe.Pointer(value))
	_, before, _, noPBefore := knobs.ClearHookCounts()
	if !knobs.Freegc(unsafe.Pointer(value), 64) {
		return "freegc refused a reusable object"
	}
	replacement := new([64]byte)
	reused := uintptr(unsafe.Pointer(replacement))
	got := knobs.ReadEntry(unsafe.Pointer(replacement))
	_, after, _, noPAfter := knobs.ClearHookCounts()
	runtime.KeepAlive(replacement)
	if reused != address {
		return "freegc did not reuse the same address"
	}
	if disabled {
		if got != entry || after != before || noPAfter != noPBefore {
			return fmt.Sprintf("disabled hook: entry=%d reusable=%d no-P=%d", got, after-before, noPAfter-noPBefore)
		}
	} else if got != 0 || after+noPAfter != before+noPBefore+1 {
		return fmt.Sprintf("enabled hook: entry=%d reusable=%d no-P=%d", got, after-before, noPAfter-noPBefore)
	}
	return ""
}

func exerciseRefusedFreegc() string {
	values := make([]*[8]byte, 0, 256)
	var first, second *[8]byte
	for i := 0; i < cap(values); i++ {
		value := new([8]byte)
		values = append(values, value)
		if len(values) > 1 && uintptr(unsafe.Pointer(values[len(values)-2]))&^15 == uintptr(unsafe.Pointer(value))&^15 {
			first, second = values[len(values)-2], value
			break
		}
	}
	if first == nil || !heapranges.Set(unsafe.Pointer(second), 8, 1, heapranges.Immutable) {
		return "could not label neighbouring tiny objects"
	}
	_, before, _, noPBefore := knobs.ClearHookCounts()
	if knobs.Freegc(unsafe.Pointer(first), 8) {
		return "freegc accepted a tiny object"
	}
	_, after, _, noPAfter := knobs.ClearHookCounts()
	if before != after || noPBefore != noPAfter || !heapranges.Any(unsafe.Pointer(second), 8) {
		return "refused free cleared its neighbour"
	}
	runtime.KeepAlive(values)
	return ""
}

func tinyFinalizer() (chan *[8]byte, uintptr, string) {
	values := make([]*[8]byte, 0, 256)
	for i := 0; i < cap(values); i++ {
		value := new([8]byte)
		values = append(values, value)
		if len(values) < 2 || uintptr(unsafe.Pointer(value))&15 != 8 {
			continue
		}
		first := values[len(values)-2]
		if uintptr(unsafe.Pointer(first))+8 != uintptr(unsafe.Pointer(value)) {
			continue
		}
		if !heapranges.Set(unsafe.Pointer(first), 8, 1, heapranges.Immutable) || !heapranges.Set(unsafe.Pointer(value), 8, 2, heapranges.Immutable) {
			return nil, 0, "could not label tiny block"
		}
		result := make(chan *[8]byte, 1)
		runtime.SetFinalizer(value, func(p *[8]byte) { result <- p })
		address := uintptr(unsafe.Pointer(first))
		runtime.KeepAlive(values)
		return result, address, ""
	}
	return nil, 0, "tiny allocations did not share a block"
}

func exerciseTinyFinalizer() string {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(16 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	finished, address, err := tinyFinalizer()
	if err != "" {
		return err
	}
	for attempt := 0; attempt < 10; attempt++ {
		runtime.GC()
		select {
		case revived := <-finished:
			first := unsafe.Add(unsafe.Pointer(revived), -8)
			if uintptr(first) != address || uintptr(unsafe.Pointer(revived))&^15 != address&^15 {
				return "revived object is not in the same block"
			}
			var buf [heapranges.MaxRanges]heapranges.Range
			left := heapranges.Ranges(first, 8, buf[:0])
			if len(left) != 1 || left[0].Origin != 1 {
				return "first tiny object lost its range"
			}
			right := heapranges.Ranges(unsafe.Pointer(revived), 8, buf[:0])
			if len(right) != 1 || right[0].Origin != 2 {
				return "revived tiny object lost its range"
			}
			runtime.KeepAlive(revived)
			return ""
		case <-time.After(100 * time.Millisecond):
		}
	}
	return "tiny finalizer did not run"
}

func exerciseReuse(disabled bool) string {
	if knobs.InitSlabWorker == nil || knobs.SetGate == nil || knobs.MakeRecord == nil || knobs.CompareEntry == nil ||
		knobs.ReadEntry == nil || knobs.ClearHooksOff == nil || knobs.ClearHookCounts == nil {
		return "missing runtime hooks"
	}
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(16 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	if disabled {
		knobs.ClearHooksOff(1)
		defer knobs.ClearHooksOff(0)
	}
	dead, live, ok := prepareReuse()
	if !ok {
		return "could not label objects"
	}
	before, _, noPBefore, _ := knobs.ClearHookCounts()
	runtime.GC()
	for _, value := range live {
		if knobs.ReadEntry(unsafe.Pointer(value)) == 0 {
			return "a live object lost its entry"
		}
	}
	allocations := make([]*[64]byte, 0, 8192)
	var reused uintptr
	var entry uint32
	for i := 0; i < cap(allocations); i++ {
		value := new([64]byte)
		allocations = append(allocations, value)
		address := uintptr(unsafe.Pointer(value))
		if dead[address] {
			reused = address
			entry = knobs.ReadEntry(unsafe.Pointer(value))
			break
		}
	}
	after, _, noPAfter, _ := knobs.ClearHookCounts()
	runtime.KeepAlive(live)
	runtime.KeepAlive(allocations)
	if reused == 0 {
		return "no dead object address was reused"
	}
	if disabled {
		if entry == 0 || after != before || noPAfter != noPBefore {
			return fmt.Sprintf("disabled hook: entry=%d swept=%d no-P=%d", entry, after-before, noPAfter-noPBefore)
		}
	} else if entry != 0 || after+noPAfter <= before+noPBefore {
		return fmt.Sprintf("enabled hook: entry=%d swept=%d no-P=%d", entry, after-before, noPAfter-noPBefore)
	}
	return ""
}
