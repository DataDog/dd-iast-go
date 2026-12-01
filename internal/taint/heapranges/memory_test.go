// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import "testing"

func TestComposeMemoryStatsClamps(t *testing.T) {
	before := ddiastClampedSamples.Load()
	stats := composeMemoryStats(memoryCounters{
		allocatedRecords: 8,
		retiredRecords:   4,
		reclaimedRecords: 6,
	})
	if stats.PendingBytes != 0 || stats.Live.Records != 4*64 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if got := ddiastClampedSamples.Load() - before; got != 1 {
		t.Fatalf("clamp count = %d, want 1", got)
	}
}

func TestComposeMemoryStats(t *testing.T) {
	before := ddiastClampedSamples.Load()
	stats := composeMemoryStats(memoryCounters{
		allocatedRecords: 30, retiredRecords: 10, lostRecords: 4,
		reclaimedRecords: 6, reclaimLostRecords: 2,
		allocatedSnapshots: 2052, retiredSnapshots: 1026,
		reclaimedSnapshots: 1026,
		tables:             2, queues: 256, tableLost: 65, slabTailLost: 3,
		mappedBytes: 1048576,
	})
	if stats.MappedBytes != 1048576 || stats.Live.Records != 16*64 ||
		stats.Live.Snapshots != 1026*64 || stats.Live.Tables != 130*64 || stats.Live.Queues != 256*64 ||
		stats.PendingBytes != 2*64 || stats.Lost.Retirement != 4*64 || stats.Lost.Reclaim != 2*64 ||
		stats.Lost.Table != 65*64 || stats.Lost.SlabTail != 3*64 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if got := ddiastClampedSamples.Load() - before; got != 0 {
		t.Fatalf("clamp count = %d, want 0", got)
	}
}
