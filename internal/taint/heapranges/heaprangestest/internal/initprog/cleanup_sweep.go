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
	"sync/atomic"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

var retainedCleanupNeighbor *[32]byte

func prepareCleanupSweep(called *atomic.Uint32, retain bool) (*[32]byte, uintptr, string) {
	values := make([]*[32]byte, 0, 256)
	for i := 0; i < cap(values); i++ {
		value := new([32]byte)
		values = append(values, value)
		if len(values) < 2 {
			continue
		}
		live, dead := values[len(values)-2], value
		if knobs.SpanIdentity(addr(live)) != knobs.SpanIdentity(addr(dead)) {
			continue
		}
		if !heapranges.Set(addr(live), 32, 1, heapranges.Immutable) || !heapranges.Set(addr(dead), 32, 1, heapranges.Immutable) {
			return nil, 0, "could not label neighboring objects"
		}
		for j := 0; j < 10000; j++ {
			runtime.AddCleanup(live, func(counter *atomic.Uint32) { counter.Add(1) }, called)
		}
		address := pointerAddress(dead)
		if retain {
			retainedCleanupNeighbor = dead
		}
		runtime.KeepAlive(values)
		return live, address, ""
	}
	return nil, 0, "no neighboring objects shared a span"
}

func exerciseCleanupSweep(disabled, retain bool) string {
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(4 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	if disabled {
		knobs.ClearHooksOff(1)
		defer knobs.ClearHooksOff(0)
	}
	var called atomic.Uint32
	live, dead, err := prepareCleanupSweep(&called, retain)
	if err != "" {
		return err
	}
	runtime.GC()
	runtime.KeepAlive(retainedCleanupNeighbor)
	retainedCleanupNeighbor = nil
	if knobs.SlotAllocated(dead) {
		return "dead neighbor slot still allocated after GC"
	}
	if !heapranges.Any(addr(live), 32) || called.Load() != 0 {
		return "live object lost taint or its cleanups ran"
	}
	entry, ok := knobs.EntryAt(dead)
	if !ok || (entry != 0) != disabled {
		return fmt.Sprintf("dead neighbor entry=%d valid=%t hook disabled=%t", entry, ok, disabled)
	}
	values := make([]*[32]byte, 0, 65536)
	for !knobs.SlotAllocated(dead) && len(values) < cap(values) {
		for i := 0; i < 256; i++ {
			values = append(values, new([32]byte))
		}
	}
	entry, ok = knobs.EntryAt(dead)
	allocated := knobs.SlotAllocated(dead)
	if !allocated || !ok || (entry != 0) != disabled || !heapranges.Any(addr(live), 32) || called.Load() != 0 {
		return fmt.Sprintf("neighbor allocations=%d allocated=%t entry=%d valid=%t live=%t cleanups=%d", len(values), allocated, entry, ok, heapranges.Any(addr(live), 32), called.Load())
	}
	runtime.KeepAlive(values)
	runtime.KeepAlive(live)
	return ""
}
