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

var ddiastClampedSamples atomic.Uint64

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
