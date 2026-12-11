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

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func exerciseMemoryLost() string {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(4 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	if !exerciseFullQueue() {
		return "full queue did not preserve lost capacity separately"
	}
	return ""
}

func exerciseLiveQueues(mode string) string {
	if !heapranges.Enabled() || knobs.Gate() != 1 {
		return "gate is not live"
	}
	queues, mapped := knobs.InitialWorkerStats()
	if mode == "default" {
		if queues != 128 || mapped != 3<<20 || !validQueues(queues) {
			return fmt.Sprintf("default init: queues=%d mapped=%d", queues, mapped)
		}
		return ""
	}
	if queues != 16 || mapped != 1<<20 || !validQueues(queues) {
		return fmt.Sprintf("minimum init: queues=%d mapped=%d", queues, mapped)
	}
	knobs.PauseReclaimer(true)
	knobs.ReclaimRound()
	value := new([65536]byte)
	p := addr(value)
	if !heapranges.Set(p, 1, 1, heapranges.Immutable) {
		return "could not label object"
	}
	bumps, pops, recycled := knobs.RecordCounts()
	_, _, _, _, lost := knobs.Retirement(16, 0)
	if !knobs.ClearOnProcessor(p, 16) || knobs.ReadEntry(p) != 0 {
		return "missing queue did not clear entry"
	}
	_, _, _, _, afterLost := knobs.Retirement(16, 0)
	afterBumps, afterPops, afterRecycled := knobs.RecordCounts()
	runtime.KeepAlive(value)
	if afterLost != lost+1 || afterBumps != bumps || afterPops != pops || afterRecycled != recycled {
		return "missing queue did not count lost capacity separately from live records"
	}
	return ""
}

func taintReuseRound(spans map[uintptr]bool) bool {
	values := make([]*[256]byte, 0, 512)
	for i := 0; i < cap(values); i++ {
		value := new([256]byte)
		values = append(values, value)
		p := addr(value)
		id := knobs.SpanIdentity(p)
		if id == 0 || !heapranges.Set(p, 1, 1, heapranges.Immutable) {
			return false
		}
		spans[id] = true
	}
	runtime.KeepAlive(values)
	return true
}

func exerciseMemoryReuse() string {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(16 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	knobs.RefillOnce()
	spans := make(map[uintptr]bool)
	var firstBumps, baseline uint64
	for round := 0; round < 10; round++ {
		if !taintReuseRound(spans) {
			return fmt.Sprintf("round %d could not taint all objects", round+1)
		}
		runtime.GC()
		runtime.GC()
		knobs.ReclaimRound()
		bumps, _, _ := knobs.RecordCounts()
		live := heapranges.ReadMemoryStats().Live.Records
		if round == 0 {
			firstBumps, baseline = bumps, live
			knobs.PauseRefiller(true)
			knobs.StartRefiller()
		} else if bumps != firstBumps || live != baseline {
			return fmt.Sprintf("round %d bumps=%d/%d live=%d/%d", round+1, bumps, firstBumps, live, baseline)
		}
		if tables := knobs.TablesCreated(); tables > uint64(len(spans)) {
			return fmt.Sprintf("round %d tables=%d distinct spans=%d", round+1, tables, len(spans))
		}
	}
	return ""
}

func offHeapTotal(m *runtime.MemStats) uint64 {
	return m.OtherSys + m.BuckHashSys + m.GCSys + m.MSpanSys + m.MCacheSys
}

func exerciseMemoryLimit() string {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	osBefore := knobs.MappedByOS()
	accountedBefore := knobs.AccountedBytes()
	_, mapped, ok := knobs.InitSlabWorker(2 << 20)
	if !ok || mapped != 1<<20 {
		return fmt.Sprintf("worker init: ok=%t mapped=%d", ok, mapped)
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	knobs.PauseRefiller(true)
	knobs.PauseReclaimer(true)
	knobs.StartRefiller()
	value := new([65536]byte)
	p := addr(value)
	if knobs.ReadEntry(p) != 0 {
		return "fresh value was not clean"
	}
	defer runtime.KeepAlive(value)
	count := 0
	for count < 20000 && heapranges.Set(p, 1, 1, heapranges.Immutable) {
		heapranges.Clear(p, 1)
		count++
	}
	if count == 0 || count == 20000 || knobs.RecordDrops() == 0 || knobs.ReadySlabs() != 0 || knobs.PopRecord() != 0 {
		return fmt.Sprintf("did not exhaust first slab: writes=%d drops=%d ready=%d", count, knobs.RecordDrops(), knobs.ReadySlabs())
	}
	drops := knobs.RecordDrops()
	start := time.Now()
	set := heapranges.Set(p, 1, 1, heapranges.Immutable)
	elapsed := time.Since(start)
	_, now := knobs.WorkerStats()
	if set || elapsed >= 100*time.Millisecond || now != mapped || knobs.RecordDrops() != drops+1 {
		return fmt.Sprintf("exhausted Set: set=%t elapsed=%s mapped=%d drops=%d", set, elapsed, now, knobs.RecordDrops()-drops)
	}
	knobs.PauseRefiller(false)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, now = knobs.WorkerStats()
		if now == 2<<20 && knobs.ReadySlabs() != 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if now != 2<<20 || knobs.ReadySlabs() == 0 {
		return fmt.Sprintf("refiller did not map second slab: mapped=%d ready=%d", now, knobs.ReadySlabs())
	}
	if !heapranges.Set(p, 1, 1, heapranges.Immutable) {
		return "Set did not recover after refill"
	}
	heapranges.Clear(p, 1)
	knobs.PauseRefiller(true)
	count = 0
	for count < 20000 && heapranges.Set(p, 1, 1, heapranges.Immutable) {
		heapranges.Clear(p, 1)
		count++
	}
	if count == 0 || count == 20000 {
		return fmt.Sprintf("did not exhaust second slab: writes=%d", count)
	}
	_, now = knobs.WorkerStats()
	runtime.ReadMemStats(&after)
	beforeOffHeap, afterOffHeap := offHeapTotal(&before), offHeapTotal(&after)
	accounted := knobs.AccountedBytes() - accountedBefore
	if now > 2<<20 || knobs.MappedByOS()-osBefore != now || accounted != now || afterOffHeap < beforeOffHeap || afterOffHeap-beforeOffHeap+(128<<10) < now {
		return fmt.Sprintf("accounting: mapped=%d os=%d accounted=%d off-heap before=%d after=%d OtherSys before=%d after=%d GCSys before=%d after=%d MSpanSys before=%d after=%d MCacheSys before=%d after=%d BuckHashSys before=%d after=%d HeapSys before=%d after=%d", now, knobs.MappedByOS()-osBefore, accounted, beforeOffHeap, afterOffHeap, before.OtherSys, after.OtherSys, before.GCSys, after.GCSys, before.MSpanSys, after.MSpanSys, before.MCacheSys, after.MCacheSys, before.BuckHashSys, after.BuckHashSys, before.HeapSys, after.HeapSys)
	}
	return ""
}
