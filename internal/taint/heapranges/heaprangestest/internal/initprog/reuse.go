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
	"unsafe"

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

func exerciseFreegc(disabled bool) string {
	if knobs.FreegcEnabled == nil || !knobs.FreegcEnabled() || knobs.Freegc == nil || knobs.InitSlabWorker == nil ||
		knobs.SetGate == nil || knobs.MakeRecord == nil || knobs.CompareEntry == nil || knobs.ReadEntry == nil ||
		knobs.ClearHooksOff == nil || knobs.ClearHookCounts == nil {
		return "runtime freegc is unavailable"
	}
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(16 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	if disabled {
		knobs.ClearHooksOff(2)
		defer knobs.ClearHooksOff(0)
	}
	value := new([64]byte)
	address := uintptr(unsafe.Pointer(value))
	entry := knobs.MakeRecord(0, 1, 0)
	if entry == 0 || !knobs.CompareEntry(unsafe.Pointer(value), 0, entry) {
		return "could not label object"
	}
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
