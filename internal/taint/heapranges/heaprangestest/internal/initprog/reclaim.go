// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"math"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func waitFor(check func() bool) bool {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return false
}

func exerciseReclaim(scenario string) bool {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if knobs.InitSlabWorker == nil || knobs.ReclaimRound == nil || knobs.PopRecord == nil {
		return false
	}
	if _, _, ok := knobs.InitSlabWorker(4 << 20); !ok {
		return false
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	switch scenario {
	case "timeout-hold":
		knobs.HoldEpoch()
		return true
	case "timeout-batch":
		knobs.PauseBatch(1)
		knobs.ReclaimRound()
		return !knobs.BatchPaused()
	case "timeout-pop":
		entry := knobs.MakeRecord(0, 1, 0)
		if entry == 0 || !knobs.Retire(0, entry, 1) {
			return false
		}
		knobs.ReclaimRound()
		knobs.PausePop(1)
		return knobs.PopRecord() == entry && !knobs.PopPaused()
	case "chain":
		tail := knobs.MakeRecord(4, 4, 0)
		head := knobs.MakeRecord(0, 4, tail)
		if tail == 0 || head == 0 || !knobs.Retire(0, head, 1) {
			return false
		}
		knobs.ReclaimRound()
		return knobs.PopRecord() == tail && knobs.PopRecord() == head && knobs.PopRecord() == 0
	case "pinned":
		if knobs.HoldEpoch == nil || knobs.HoldStarted == nil || knobs.ReleaseHold == nil {
			return false
		}
		done := make(chan struct{})
		go func() { knobs.HoldEpoch(); close(done) }()
		defer knobs.ReleaseHold()
		if !waitFor(knobs.HoldStarted) {
			return false
		}
		entry := knobs.MakeRecord(0, 4, 0)
		if entry == 0 || !knobs.Retire(0, entry, 1) {
			return false
		}
		for i := 0; i < 300; i++ {
			knobs.ReclaimRound()
			if knobs.PopRecord() != 0 {
				return false
			}
		}
		knobs.ReleaseHold()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			return false
		}
		knobs.ReclaimRound()
		return knobs.PopRecord() == entry
	case "batch":
		entry := knobs.MakeRecord(0, 4, 0)
		if entry == 0 || knobs.PauseBatch == nil || knobs.BatchPaused == nil {
			return false
		}
		knobs.PauseBatch(1)
		defer knobs.PauseBatch(0)
		done := make(chan struct{})
		go func() { knobs.ReclaimRound(); close(done) }()
		if !waitFor(knobs.BatchPaused) || !knobs.Retire(0, entry, 1) {
			return false
		}
		knobs.PauseBatch(0)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			return false
		}
		if knobs.PopRecord() != 0 {
			return false
		}
		knobs.ReclaimRound()
		return knobs.PopRecord() == entry
	case "snapshot":
		if knobs.SnapshotEntry == nil || !heapranges.StartOwner(3, 5) || !heapranges.AttachSnapshotArea(3, 5) {
			return false
		}
		old := knobs.SnapshotEntry(3)
		value := [4]byte{1, 2, 3, 4}
		if old == 0 {
			return false
		}
		if _, ok := knobs.StoreSnapshot(3, 5, addr(&value[0]), 4); !ok || !heapranges.EndOwner(3, 5) {
			return false
		}
		knobs.ReclaimRound()
		if !heapranges.StartOwner(3, 6) || !heapranges.AttachSnapshotArea(3, 6) || knobs.SnapshotEntry(3) != old {
			return false
		}
		offset, ok := knobs.StoreSnapshot(3, 6, addr(&value[0]), 4)
		if !ok || offset != 0 {
			return false
		}
		object := new([131072]byte)
		defer runtime.KeepAlive(object)
		copy(object[:4], value[:])
		p := addr(&object[0])
		origin := setOrigin(3, 6, 1)
		if !heapranges.Set(p, 4, origin, heapranges.Exposed) {
			return false
		}
		var buf [heapranges.MaxRanges]heapranges.Range
		got := heapranges.Ranges(p, 4, buf[:0])
		return len(got) == 1 && got[0].Origin == origin
	case "snapshot-list":
		for _, slot := range []uint32{3, 4} {
			if !heapranges.StartOwner(slot, 1) || !heapranges.AttachSnapshotArea(slot, 1) {
				return false
			}
		}
		first, second := knobs.SnapshotEntry(3), knobs.SnapshotEntry(4)
		if first == 0 || second == 0 || first == second || !heapranges.EndOwner(3, 1) || !heapranges.EndOwner(4, 1) {
			return false
		}
		knobs.ReclaimRound()
		for _, slot := range []uint32{3, 4} {
			if !heapranges.StartOwner(slot, 2) || !heapranges.AttachSnapshotArea(slot, 2) {
				return false
			}
		}
		a, b := knobs.SnapshotEntry(3), knobs.SnapshotEntry(4)
		if a == b || (a != first && a != second) || (b != first && b != second) {
			return false
		}
		knobs.ReclaimRound()
		if !heapranges.StartOwner(5, 1) || !heapranges.AttachSnapshotArea(5, 1) {
			return false
		}
		third := knobs.SnapshotEntry(5)
		return third != 0 && third != a && third != b
	case "snapshot-exhausted":
		if !heapranges.StartOwner(3, 1) || !heapranges.AttachSnapshotArea(3, 1) {
			return false
		}
		old := knobs.SnapshotEntry(3)
		for knobs.AllocateUnits(1) != 0 {
		}
		if old == 0 || !heapranges.EndOwner(3, 1) {
			return false
		}
		knobs.ReclaimRound()
		return heapranges.StartOwner(3, 2) && heapranges.AttachSnapshotArea(3, 2) && knobs.SnapshotEntry(3) == old && knobs.AllocateUnits(1) == 0
	case "writer-reuse":
		value := new([65536]byte)
		defer runtime.KeepAlive(value)
		p := addr(&value[0])
		origin := setOrigin(3, 5, 1)
		var first uint32
		for i := 0; i < 300; i++ {
			if !heapranges.Set(p, 4, origin, heapranges.Immutable) {
				return false
			}
			entry := knobs.ReadEntry(p)
			if i == 0 {
				first = entry
			} else if entry != first {
				return false
			}
			heapranges.Clear(p, 4)
			knobs.ReclaimRound()
		}
		return first != 0
	case "free-list-aba":
		a, b := knobs.MakeRecord(0, 1, 0), knobs.MakeRecord(0, 1, 0)
		if a == 0 || b == 0 || !knobs.Retire(0, a, 1) || !knobs.Retire(0, b, 1) {
			return false
		}
		knobs.ReclaimRound()
		knobs.PausePop(1)
		defer knobs.PausePop(0)
		done := make(chan uint32, 1)
		go func() { done <- knobs.PopRecord() }()
		if !waitFor(knobs.PopPaused) {
			return false
		}
		first, second := knobs.PopRecord(), knobs.PopRecord()
		if first == 0 || second == 0 || first == second || !knobs.Retire(0, first, 1) || !knobs.Retire(0, second, 1) {
			return false
		}
		for i := 0; i < 300; i++ {
			knobs.ReclaimRound()
			if knobs.PopRecord() != 0 {
				return false
			}
		}
		knobs.PausePop(0)
		select {
		case stale := <-done:
			if stale != 0 {
				return false
			}
		case <-time.After(2 * time.Second):
			return false
		}
		knobs.ReclaimRound()
		x, y := knobs.PopRecord(), knobs.PopRecord()
		return x != 0 && y != 0 && x != y && (x == first || x == second) && (y == first || y == second) && knobs.PopRecord() == 0
	case "reader-paused":
		return exercisePausedReader(false)
	case "reader-unannounced":
		return exercisePausedReader(true)
	case "two-writers":
		return exerciseTwoWriters()
	case "two-writers-poison":
		return exerciseTwoWritersPoison()
	case "writer-paused":
		return exercisePausedWriter()
	case "full-queue":
		return exerciseFullQueue()
	case "unpublished-cas":
		return exerciseUnpublishedCAS()
	case "unpublished-partial":
		return exerciseUnpublishedPartial()
	case "concurrent-sweep":
		return exerciseConcurrentSweep()
	case "parallel-rounds":
		entries := make(map[uint32]bool)
		for i := 0; i < 32; i++ {
			entry := knobs.MakeRecord(0, 1, 0)
			if entry == 0 || !knobs.Retire(0, entry, 1) {
				return false
			}
			entries[entry] = true
		}
		var rounds sync.WaitGroup
		for i := 0; i < 4; i++ {
			rounds.Add(1)
			go func() {
				defer rounds.Done()
				for j := 0; j < 10; j++ {
					knobs.ReclaimRound()
				}
			}()
		}
		rounds.Wait()
		for i := 0; i < 32; i++ {
			entry := knobs.PopRecord()
			if !entries[entry] {
				return false
			}
			delete(entries, entry)
		}
		return len(entries) == 0 && knobs.PopRecord() == 0
	case "concurrent":
		values := make([]*[65536]byte, 4)
		var failed atomic.Bool
		var workers sync.WaitGroup
		for i := range values {
			values[i] = new([65536]byte)
			workers.Add(1)
			go func(value *[65536]byte) {
				defer workers.Done()
				p := addr(&value[0])
				origin := setOrigin(3, 5, 1)
				for j := 0; j < 500; j++ {
					if !heapranges.Set(p, 4, origin, heapranges.Immutable) {
						failed.Store(true)
						return
					}
					var buf [heapranges.MaxRanges]heapranges.Range
					got := heapranges.Ranges(p, 4, buf[:0])
					if len(got) != 1 || got[0].Origin != origin {
						failed.Store(true)
						return
					}
					heapranges.Clear(p, 4)
				}
			}(values[i])
		}
		done := make(chan struct{})
		go func() { workers.Wait(); close(done) }()
		for {
			select {
			case <-done:
				runtime.KeepAlive(values)
				return !failed.Load()
			default:
				knobs.ReclaimRound()
				runtime.Gosched()
			}
		}
	}
	return false
}
