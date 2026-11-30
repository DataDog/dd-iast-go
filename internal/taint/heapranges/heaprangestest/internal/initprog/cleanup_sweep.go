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
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func prepareCleanupSweep(called *atomic.Uint32) (*[32]byte, uintptr, string) {
	values := make([]*[32]byte, 0, 256)
	for i := 0; i < cap(values); i++ {
		value := new([32]byte)
		values = append(values, value)
		if len(values) < 2 {
			continue
		}
		live, dead := values[len(values)-2], value
		if knobs.SpanIdentity(unsafe.Pointer(live)) != knobs.SpanIdentity(unsafe.Pointer(dead)) {
			continue
		}
		if !heapranges.Set(unsafe.Pointer(live), 32, 1, heapranges.Immutable) || !heapranges.Set(unsafe.Pointer(dead), 32, 1, heapranges.Immutable) {
			return nil, 0, "could not label neighboring objects"
		}
		for j := 0; j < 10000; j++ {
			runtime.AddCleanup(live, func(counter *atomic.Uint32) { counter.Add(1) }, called)
		}
		address := uintptr(unsafe.Pointer(dead))
		runtime.KeepAlive(values)
		return live, address, ""
	}
	return nil, 0, "no neighboring objects shared a span"
}

func exerciseCleanupSweep(disabled bool) string {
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
	live, dead, err := prepareCleanupSweep(&called)
	if err != "" {
		return err
	}
	runtime.GC()
	if !heapranges.Any(unsafe.Pointer(live), 32) || called.Load() != 0 {
		return "live object lost taint or its cleanups ran"
	}
	values := make([]*[32]byte, 0, 4096)
	found := false
	for i := 0; i < cap(values); i++ {
		value := new([32]byte)
		values = append(values, value)
		p := unsafe.Pointer(value)
		if uintptr(p) == dead {
			found = true
			if tainted := heapranges.Any(p, 32); tainted != disabled {
				return fmt.Sprintf("reused neighbor tainted=%t, hook disabled=%t", tainted, disabled)
			}
			break
		}
	}
	if !found || !heapranges.Any(unsafe.Pointer(live), 32) || called.Load() != 0 {
		return fmt.Sprintf("neighbor reused=%t or live object changed", found)
	}
	runtime.KeepAlive(values)
	runtime.KeepAlive(live)
	return ""
}
