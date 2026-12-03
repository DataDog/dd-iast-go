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

var retainedCleanupNeighbors []*[32]byte

func prepareCleanupSweep(called *atomic.Uint32, mode string) (*[32]byte, []uintptr, string) {
	values := make([]*[32]byte, 256)
	for i := range values {
		values[i] = new([32]byte)
	}
	var live *[32]byte
	var neighbors []*[32]byte
	for i, candidate := range values {
		span := knobs.SpanIdentity(addr(candidate))
		neighbors = neighbors[:0]
		for _, value := range values[i+1:] {
			if knobs.SpanIdentity(addr(value)) == span {
				neighbors = append(neighbors, value)
				if len(neighbors) == 64 {
					break
				}
			}
		}
		if len(neighbors) >= 16 {
			live = candidate
			break
		}
	}
	if live == nil || !heapranges.Set(addr(live), 32, 1, heapranges.Immutable) {
		return nil, nil, "not enough labeled neighbors shared a span"
	}
	dead := make([]uintptr, 0, len(neighbors))
	for _, value := range neighbors {
		if !heapranges.Set(addr(value), 32, 1, heapranges.Immutable) {
			return nil, nil, "could not label neighboring objects"
		}
		dead = append(dead, pointerAddress(value))
		if mode == "retained" || (mode == "partially-retained" && len(dead) <= len(neighbors)/2) {
			retainedCleanupNeighbors = append(retainedCleanupNeighbors, value)
		}
	}
	for j := 0; j < 10000; j++ {
		runtime.AddCleanup(live, func(counter *atomic.Uint32) { counter.Add(1) }, called)
	}
	runtime.KeepAlive(values)
	return live, dead, ""
}

func exerciseCleanupSweep(mode string) string {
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
	disabled := mode == "disabled"
	if disabled {
		knobs.ClearHooksOff(1)
		defer knobs.ClearHooksOff(0)
	}
	var called atomic.Uint32
	live, candidates, err := prepareCleanupSweep(&called, mode)
	if err != "" {
		return err
	}
	runtime.GC()
	runtime.KeepAlive(retainedCleanupNeighbors)
	retainedCleanupNeighbors = nil
	free := candidates[:0]
	for _, candidate := range candidates {
		if !knobs.SlotAllocated(candidate) {
			free = append(free, candidate)
		}
	}
	if len(free) == 0 {
		return "dead neighbor slot still allocated after GC"
	}
	if !heapranges.Any(addr(live), 32) || called.Load() != 0 {
		return "live object lost taint or its cleanups ran"
	}
	for _, candidate := range free {
		entry, ok := knobs.EntryAt(candidate)
		if !ok || (entry != 0) != disabled {
			return fmt.Sprintf("dead neighbor entry=%d valid=%t hook disabled=%t", entry, ok, disabled)
		}
	}
	values := make([]*[32]byte, 0, 65536)
	var dead uintptr
	for dead == 0 && len(values) < cap(values) {
		value := new([32]byte)
		values = append(values, value)
		address := pointerAddress(value)
		for _, candidate := range free {
			if address == candidate {
				dead = address
				break
			}
		}
	}
	entry, ok := knobs.EntryAt(dead)
	allocated := knobs.SlotAllocated(dead)
	if !allocated || !ok || (entry != 0) != disabled || !heapranges.Any(addr(live), 32) || called.Load() != 0 {
		return fmt.Sprintf("neighbor allocations=%d allocated=%t entry=%d valid=%t live=%t cleanups=%d", len(values), allocated, entry, ok, heapranges.Any(addr(live), 32), called.Load())
	}
	runtime.KeepAlive(values)
	runtime.KeepAlive(live)
	return ""
}
