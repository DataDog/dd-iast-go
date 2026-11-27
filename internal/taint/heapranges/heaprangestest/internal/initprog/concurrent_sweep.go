// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func makeTaintedGarbage(origin heapranges.Origin) bool {
	values := make([]*[256]byte, 128)
	for i := range values {
		values[i] = new([256]byte)
		if !heapranges.Set(unsafe.Pointer(values[i]), 1, origin, heapranges.Immutable) {
			return false
		}
	}
	runtime.KeepAlive(values)
	return true
}

func exerciseConcurrentSweep() bool {
	if !heapranges.StartOwner(3, 5) {
		return false
	}
	origin := setOrigin(3, 5, 1)
	self := heapranges.OwnerOf(3, 5)
	knobs.RefillOnce()
	knobs.StartRefiller()
	start := make(chan struct{})
	var failed atomic.Bool
	var workers sync.WaitGroup
	for i := 0; i < 4; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			source, dest := new([65536]byte), new([65536]byte)
			sp, dp := unsafe.Pointer(source), unsafe.Pointer(dest)
			if knobs.ReadEntry(sp) != 0 || knobs.ReadEntry(dp) != 0 {
				failed.Store(true)
				return
			}
			<-start
			for j := 0; j < 150; j++ {
				if !heapranges.Set(sp, 1, origin, heapranges.Immutable) || !heapranges.Copy(dp, sp, 1, heapranges.Immutable, self) {
					failed.Store(true)
					break
				}
				var buf [heapranges.MaxRanges]heapranges.Range
				ranges := heapranges.Ranges(dp, 1, buf[:0])
				if len(ranges) != 1 || ranges[0].Len != 1 || ranges[0].Origin != origin {
					failed.Store(true)
					break
				}
				heapranges.Clear(dp, 1)
				heapranges.Clear(sp, 1)
			}
			runtime.KeepAlive(source)
			runtime.KeepAlive(dest)
		}()
	}
	before, _, beforeNoP, _ := knobs.ClearHookCounts()
	close(start)
	for i := 0; i < 10; i++ {
		if !makeTaintedGarbage(origin) {
			failed.Store(true)
			break
		}
		runtime.GC()
	}
	workers.Wait()
	if failed.Load() {
		return false
	}
	after, _, afterNoP, _ := knobs.ClearHookCounts()
	if after+afterNoP <= before+beforeNoP {
		return false
	}
	knobs.PauseReclaimer(true)
	knobs.ReclaimRound()
	seen := make(map[uint32]bool)
	for {
		entry := knobs.PopRecord()
		if entry == 0 {
			return len(seen) != 0
		}
		if seen[entry] {
			return false
		}
		seen[entry] = true
	}
}
