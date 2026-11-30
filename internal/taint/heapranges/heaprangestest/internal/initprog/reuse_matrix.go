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
	"strconv"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func prepareReuseBatch(size, count int) (map[uintptr]bool, [][]byte, string) {
	dead := make(map[uintptr]bool, count)
	live := make([][]byte, 0, count/4)
	for i := 0; i < count; i++ {
		if i%64 == 0 {
			knobs.RefillOnce()
		}
		value := make([]byte, size)
		value[0] = 1
		p := unsafe.Pointer(&value[0])
		if knobs.ReadEntry(p) == 0 {
			entry := knobs.MakeRecord(0, 1, 0)
			if entry == 0 || !knobs.CompareEntry(p, 0, entry) {
				return nil, nil, "could not label object"
			}
		}
		if i%4 == 0 {
			live = append(live, value)
		} else {
			dead[uintptr(p)] = true
		}
	}
	return dead, live, ""
}

func exerciseReuseMatrix(raw string) string {
	size, err := strconv.Atoi(raw)
	if err != nil || size < 8 || size > 1<<20 {
		return "invalid object size"
	}
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(64 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	const total = 2000
	batch := total
	if size == 1<<20 {
		batch = 64
	}
	var reused int
	for start := 0; start < total; start += batch {
		count := batch
		if total-start < count {
			count = total - start
		}
		dead, live, failure := prepareReuseBatch(size, count)
		if failure != "" {
			return fmt.Sprintf("size %d batch %d: %s", size, start, failure)
		}
		runtime.GC()
		for _, value := range live {
			if knobs.ReadEntry(unsafe.Pointer(&value[0])) == 0 {
				return fmt.Sprintf("size %d: live object lost its entry", size)
			}
		}
		attempts := batch
		if size == 8 {
			attempts *= 16
		}
		allocations := make([][]byte, 0, attempts)
		for i := 0; i < attempts; i++ {
			value := make([]byte, size)
			allocations = append(allocations, value)
			p := unsafe.Pointer(&value[0])
			if dead[uintptr(p)] {
				reused++
				if entry := knobs.ReadEntry(p); entry != 0 {
					return fmt.Sprintf("size %d: reused object has entry %d", size, entry)
				}
			}
		}
		runtime.KeepAlive(live)
		runtime.KeepAlive(allocations)
		knobs.ReclaimRound()
	}
	if reused == 0 {
		return fmt.Sprintf("size %d: no object address was reused", size)
	}
	return ""
}
