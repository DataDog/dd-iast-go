// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import "sync/atomic"

type memoryCounters struct {
	reclaimedRecords, reclaimedSnapshots     uint64
	reclaimLostRecords, reclaimLostSnapshots uint64
	retiredRecords, retiredSnapshots         uint64
	lostRecords, lostSnapshots               uint64
	allocatedRecords, allocatedSnapshots     uint64
	tables, queues, tableLost, slabTailLost  uint64
	mappedBytes                              uint64
}

// MemoryStats contains heap taint memory sizes in bytes.
type MemoryStats struct {
	MappedBytes uint64
	Live        struct {
		Records, Tables, Queues, Snapshots uint64
	}
	PendingBytes uint64
	Lost         struct {
		Retirement, Reclaim, Table, SlabTail uint64
	}
}

var (
	ddiastClampedSamples      atomic.Uint64
	runtimeReadMemoryCounters func(*[14]uint64)
)

// ReadMemoryStats returns a concurrent sample of heap taint memory in bytes.
func ReadMemoryStats() MemoryStats {
	if runtimeReadMemoryCounters == nil {
		return MemoryStats{}
	}
	var raw [14]uint64
	runtimeReadMemoryCounters(&raw)
	return composeMemoryStats(memoryCounters{
		reclaimedRecords: raw[0], reclaimedSnapshots: raw[1],
		reclaimLostRecords: raw[2], reclaimLostSnapshots: raw[3],
		retiredRecords: raw[4], retiredSnapshots: raw[5],
		lostRecords: raw[6], lostSnapshots: raw[7],
		allocatedRecords: raw[8], allocatedSnapshots: raw[9],
		tables: raw[10], queues: raw[11], tableLost: raw[12], slabTailLost: raw[13],
		mappedBytes: mappedByOS.Load(),
	})
}

func reportMemory(yield func(name, tag string, bytes uint64)) {
	s := ReadMemoryStats()
	yield("taint.memory.mapped_bytes", "", s.MappedBytes)
	yield("taint.memory.live_bytes", "kind:records", s.Live.Records)
	yield("taint.memory.live_bytes", "kind:tables", s.Live.Tables)
	yield("taint.memory.live_bytes", "kind:queues", s.Live.Queues)
	yield("taint.memory.live_bytes", "kind:snapshots", s.Live.Snapshots)
	yield("taint.memory.pending_bytes", "", s.PendingBytes)
	yield("taint.memory.lost_bytes", "reason:retirement", s.Lost.Retirement)
	yield("taint.memory.lost_bytes", "reason:reclaim", s.Lost.Reclaim)
	yield("taint.memory.lost_bytes", "reason:table", s.Lost.Table)
	yield("taint.memory.lost_bytes", "reason:slab_tail", s.Lost.SlabTail)
}

func subtractMemory(a, b uint64) uint64 {
	if a < b {
		ddiastClampedSamples.Add(1)
		return 0
	}
	return a - b
}

func composeMemoryStats(c memoryCounters) (s MemoryStats) {
	const unit = uint64(64)
	s.MappedBytes = c.mappedBytes
	s.Live.Records = subtractMemory(c.allocatedRecords, c.retiredRecords+c.lostRecords) * unit
	s.Live.Snapshots = subtractMemory(c.allocatedSnapshots, c.retiredSnapshots+c.lostSnapshots) * unit
	s.Live.Tables = c.tables * 65 * unit
	s.Live.Queues = c.queues * unit
	s.PendingBytes = (subtractMemory(c.retiredRecords, c.reclaimedRecords+c.reclaimLostRecords) +
		subtractMemory(c.retiredSnapshots, c.reclaimedSnapshots+c.reclaimLostSnapshots)) * unit
	s.Lost.Retirement = (c.lostRecords + c.lostSnapshots) * unit
	s.Lost.Reclaim = (c.reclaimLostRecords + c.reclaimLostSnapshots) * unit
	s.Lost.Table = c.tableLost * unit
	s.Lost.SlabTail = c.slabTailLost * unit
	return s
}
