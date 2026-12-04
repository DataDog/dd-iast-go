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

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func accountingChain(p unsafe.Pointer, ranges int) bool {
	for i := 0; i < ranges; i++ {
		if !heapranges.Set(unsafe.Add(p, i*2), 1, setOrigin(3, 1, uint64(i+1)), heapranges.Immutable) {
			return false
		}
	}
	return true
}

func accountingDrain() bool {
	for round := 0; round < 10; round++ {
		knobs.ReclaimRound()
		empty := true
		for i := uint32(0); i < 1024; i++ {
			if knobs.QueueDepth(i) != 0 {
				empty = false
				break
			}
		}
		if empty {
			return true
		}
	}
	return false
}

func exerciseMemoryAccounting(scenario string) string {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if !heapranges.Enabled() || knobs.PauseRetire == nil || knobs.QueueDepth == nil || knobs.ReadMemoryCounters == nil || knobs.PublishedReady == nil {
		return "accounting controls unavailable"
	}
	knobs.PauseReclaimer(true)
	if !waitFor(func() bool { return knobs.PublishedReady() >= 2 }) {
		return "slab worker did not reach its ready target"
	}
	if !heapranges.StartOwner(3, 1) {
		return "owner setup failed"
	}
	switch scenario {
	case "retire_publish_interleaving":
		return exerciseRetireInterleaving()
	case "slab_reservation_interleaving":
		return exerciseSlabInterleaving(false)
	case "slab_rollover_interleaving":
		return exerciseSlabInterleaving(true)
	default:
		return exerciseMemoryQueue()
	}
}

func exerciseMemoryQueue() string {
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	objects := [4]*[65536]byte{new([65536]byte), new([65536]byte), new([65536]byte), new([65536]byte)}
	defer runtime.KeepAlive(objects)
	for i, tc := range []struct {
		ranges  int
		records uint32
	}{{9, 3}, {9, 3}, {5, 2}, {1, 1}} {
		p := addr(objects[i])
		if !accountingChain(p, tc.ranges) {
			return fmt.Sprintf("chain %d setup failed", i)
		}
		want, got := knobs.ChainLengths(knobs.ReadEntry(p))
		if want != tc.records || got != want {
			return fmt.Sprintf("chain %d length %d/%d", i, want, got)
		}
	}
	if !heapranges.StartOwner(7, 1) || !heapranges.AttachSnapshotArea(7, 1) || !accountingDrain() {
		return "snapshot or baseline setup failed"
	}
	s0 := heapranges.ReadMemoryStats()
	var r0 [14]uint64
	knobs.ReadMemoryCounters(&r0)
	_, lost0 := knobs.RetireTotals()
	heapranges.Clear(addr(objects[2]), 64)
	s1 := heapranges.ReadMemoryStats()
	if s1.PendingBytes != s0.PendingBytes+4*64 || s1.Live.Records+4*64 != s0.Live.Records {
		return fmt.Sprintf("pending chain: before=%+v after=%+v", s0, s1)
	}
	for i := 0; i < 1023; i++ {
		entry := knobs.MakeRecord(0, 1, 0)
		if entry == 0 || !knobs.Retire(0, entry, 1) {
			return fmt.Sprintf("queue fill failed at %d", i)
		}
	}
	s2 := heapranges.ReadMemoryStats()
	_, lost2 := knobs.RetireTotals()
	if knobs.QueueDepth(0) != 1024 || s2.PendingBytes != s1.PendingBytes+2046*64 || s2.Live.Records != s1.Live.Records || lost2 != lost0 {
		return fmt.Sprintf("queue fill: depth=%d lost=%d/%d before=%+v after=%+v", knobs.QueueDepth(0), lost2, lost0, s1, s2)
	}
	heapranges.Clear(addr(objects[1]), 64)
	s3 := heapranges.ReadMemoryStats()
	_, lost3 := knobs.RetireTotals()
	if lost3 != lost0+1 || s3.Lost.Retirement != s2.Lost.Retirement+6*64 || s3.Live.Records+6*64 != s2.Live.Records || s3.PendingBytes != s2.PendingBytes || knobs.QueueDepth(0) != 1024 {
		return fmt.Sprintf("lost chain: before=%+v after=%+v lost=%d/%d", s2, s3, lost3, lost0)
	}
	heapranges.Clear(addr(objects[3]), 64)
	s4 := heapranges.ReadMemoryStats()
	if s4.Lost.Retirement != s3.Lost.Retirement+2*64 {
		return fmt.Sprintf("lost single record: before=%+v after=%+v", s3, s4)
	}
	if !heapranges.EndOwner(7, 1) {
		return "end owner failed"
	}
	s5 := heapranges.ReadMemoryStats()
	if s5.Lost.Retirement != s4.Lost.Retirement+1026*64 || s5.Live.Snapshots+1026*64 != s4.Live.Snapshots {
		return fmt.Sprintf("lost snapshot: before=%+v after=%+v", s4, s5)
	}
	knobs.ReclaimRound()
	s6 := heapranges.ReadMemoryStats()
	var r6 [14]uint64
	knobs.ReadMemoryCounters(&r6)
	if s6.PendingBytes != s0.PendingBytes || r6[0] != r0[0]+2050 || s6.Lost.Reclaim != s0.Lost.Reclaim || knobs.QueueDepth(0) != 0 || s6.Live.Records+12*64 != s0.Live.Records {
		return fmt.Sprintf("reclaim: before=%+v after=%+v reclaimed=%d/%d depth=%d", s0, s6, r6[0], r0[0], knobs.QueueDepth(0))
	}
	free, ok := knobs.FreeUnits()
	total := s6.Live.Records + s6.Live.Tables + s6.Live.Queues + s6.Live.Snapshots + s6.PendingBytes + s6.Lost.Retirement + s6.Lost.Reclaim + s6.Lost.Table + s6.Lost.SlabTail + free*64
	if !ok || total != s6.MappedBytes {
		return fmt.Sprintf("identity: mapped=%d total=%d free=%d stats=%+v", s6.MappedBytes, total, free, s6)
	}
	if knobs.ClampedSamples() != 0 {
		return "accounting sample clamped"
	}
	provider := telemetry.HeapTaintMemory()
	if provider == nil {
		return "memory reporter not registered"
	}
	got := make(map[string]uint64)
	provider(func(name, tag string, value uint64) { got[name+"/"+tag] = value })
	want := map[string]uint64{
		"taint.memory.mapped_bytes/":                s6.MappedBytes,
		"taint.memory.live_bytes/kind:records":      s6.Live.Records,
		"taint.memory.live_bytes/kind:tables":       s6.Live.Tables,
		"taint.memory.live_bytes/kind:queues":       s6.Live.Queues,
		"taint.memory.live_bytes/kind:snapshots":    s6.Live.Snapshots,
		"taint.memory.pending_bytes/":               s6.PendingBytes,
		"taint.memory.lost_bytes/reason:retirement": s6.Lost.Retirement,
		"taint.memory.lost_bytes/reason:reclaim":    s6.Lost.Reclaim,
		"taint.memory.lost_bytes/reason:table":      s6.Lost.Table,
		"taint.memory.lost_bytes/reason:slab_tail":  s6.Lost.SlabTail,
	}
	if len(got) != len(want) {
		return fmt.Sprintf("reporter series: %v", got)
	}
	for name, value := range want {
		if got[name] != value {
			return fmt.Sprintf("reporter %s = %d, want %d", name, got[name], value)
		}
	}
	return ""
}

func exerciseSlabInterleaving(rollover bool) string {
	runtime.GOMAXPROCS(4)
	if knobs.PauseSlab == nil || knobs.SlabPaused == nil || knobs.SlabRemaining == nil || knobs.SlabBump == nil || knobs.AllocateLost == nil {
		return "slab accounting controls unavailable"
	}
	remaining := knobs.SlabRemaining()
	if remaining <= 100 {
		return fmt.Sprintf("not enough slab space: %d", remaining)
	}
	old := knobs.AllocateLost(remaining - 100)
	if old == 0 || knobs.SlabRemaining() != 100 {
		return "slab setup failed"
	}
	tail := knobs.TailUnits()
	done := make(chan uint32, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		knobs.PauseSlab(true)
		done <- knobs.AllocateLost(65)
	}()
	if !waitFor(knobs.SlabPaused) {
		knobs.PauseSlab(false)
		<-done
		return "slab reservation did not pause"
	}
	first := knobs.AllocateLost(65)
	second := uint32(0)
	if rollover {
		second = knobs.AllocateLost(65)
	}
	knobs.PauseSlab(false)
	paused := <-done
	if first == 0 || (rollover && (second == 0 || paused != 0)) || (!rollover && paused == 0) {
		return fmt.Sprintf("reservation results: first=%d second=%d paused=%d rollover=%t", first, second, paused, rollover)
	}
	if knobs.PauseTimeout() || knobs.TailUnits() != tail+35 || knobs.SlabBump(old) != 1<<14 {
		return fmt.Sprintf("rollover: tail=%d/%d bump=%d timeout=%t", tail, knobs.TailUnits(), knobs.SlabBump(old), knobs.PauseTimeout())
	}
	if !waitFor(func() bool { return knobs.PublishedReady() >= 2 }) {
		return "slab worker did not refill"
	}
	s := heapranges.ReadMemoryStats()
	free, ok := knobs.FreeUnits()
	total := s.Live.Records + s.Live.Tables + s.Live.Queues + s.Live.Snapshots + s.PendingBytes + s.Lost.Retirement + s.Lost.Reclaim + s.Lost.Table + s.Lost.SlabTail + free*64
	if !ok || total != s.MappedBytes || knobs.ClampedSamples() != 0 {
		return fmt.Sprintf("rollover identity: mapped=%d total=%d free=%d stats=%+v clamps=%d", s.MappedBytes, total, free, s, knobs.ClampedSamples())
	}
	return ""
}

func exerciseRetireInterleaving() string {
	runtime.GOMAXPROCS(4)
	object := new([65536]byte)
	defer runtime.KeepAlive(object)
	p := addr(object)
	if !accountingChain(p, 5) || !accountingDrain() {
		return "interleaving setup failed"
	}
	s0 := heapranges.ReadMemoryStats()
	var r0 [14]uint64
	knobs.ReadMemoryCounters(&r0)
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		knobs.PauseRetire(true)
		heapranges.Clear(p, 64)
		close(done)
	}()
	if !waitFor(knobs.RetirePaused) {
		knobs.PauseRetire(false)
		<-done
		return "retire did not pause"
	}
	s1 := heapranges.ReadMemoryStats()
	knobs.ReclaimRound()
	s2 := heapranges.ReadMemoryStats()
	var r2 [14]uint64
	knobs.ReadMemoryCounters(&r2)
	knobs.PauseRetire(false)
	<-done
	s3 := heapranges.ReadMemoryStats()
	knobs.ReclaimRound()
	s4 := heapranges.ReadMemoryStats()
	var r4 [14]uint64
	knobs.ReadMemoryCounters(&r4)
	if knobs.PauseTimeout() || s1.PendingBytes != s0.PendingBytes+4*64 || s1.Live.Records+4*64 != s0.Live.Records || s2.PendingBytes != s1.PendingBytes || r2[0] != r0[0] || s3.PendingBytes != s1.PendingBytes || s4.PendingBytes != s0.PendingBytes || r4[0] != r0[0]+4 || knobs.ClampedSamples() != 0 {
		return fmt.Sprintf("interleaving: %v %v %v %v %v reclaimed=%d/%d/%d timeout=%t clamps=%d", s0, s1, s2, s3, s4, r0[0], r2[0], r4[0], knobs.PauseTimeout(), knobs.ClampedSamples())
	}
	var finished atomic.Bool
	var failed atomic.Bool
	go func() {
		defer finished.Store(true)
		for i := 0; i < 1000; i++ {
			if !heapranges.Set(p, 1, setOrigin(3, 1, 1), heapranges.Immutable) {
				failed.Store(true)
				return
			}
			heapranges.Clear(p, 1)
		}
	}()
	for !finished.Load() {
		s := heapranges.ReadMemoryStats()
		if knobs.ClampedSamples() != 0 || s.PendingBytes >= 1<<40 {
			return fmt.Sprintf("stress sample invalid: %+v clamps=%d", s, knobs.ClampedSamples())
		}
		knobs.ReclaimRound()
	}
	if failed.Load() || knobs.ClampedSamples() != 0 {
		return "stress writer failed or a sample clamped"
	}
	return ""
}
