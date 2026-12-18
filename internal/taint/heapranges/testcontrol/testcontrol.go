// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package testcontrol gives tests outside the heap range packages the controls
// of the woven runtime that they need. It is for tests only: production code
// must not import it.
package testcontrol

import (
	"time"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

// Available reports whether the build is woven, so that the controls have an effect.
func Available() bool {
	return knobs.SnapshotsOff != nil && knobs.MakeRecord != nil && knobs.PauseRefiller != nil &&
		knobs.PauseReclaimer != nil && knobs.PublishedReady != nil
}

// ObservedWritesOnly makes the runtime distrust every label on memory that the
// application can write, instead of comparing the bytes with their snapshot.
func ObservedWritesOnly(on bool) {
	if knobs.SnapshotsOff == nil {
		return
	}
	value := uint32(0)
	if on {
		value = 1
	}
	knobs.SnapshotsOff(value)
}

// ExhaustRecords empties the record pool and keeps it empty until restore runs.
// The records that it takes are not given back, so each call uses taint memory.
func ExhaustRecords() (restore func()) {
	if !Available() {
		return func() {}
	}
	knobs.PauseRefiller(true)
	knobs.PauseReclaimer(true)
	for knobs.MakeRecord(0, 1, 0) != 0 {
	}
	return func() {
		knobs.PauseReclaimer(false)
		knobs.PauseRefiller(false)
		// The runtime counts a new slab before it links the slab into the list that an allocation reads:
		// the wait is for the list.
		deadline := time.Now().Add(5 * time.Second)
		for knobs.PublishedReady() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
	}
}

// WaitForFreeMemory waits until the runtime has needed bytes of free taint
// memory, for the given time at most. It reports whether the memory is free.
// The runtime gets the taint memory of a request back some time after the
// request ends, so a test that sends requests faster than that uses this wait.
func WaitForFreeMemory(needed uint64, limit time.Duration) bool {
	for deadline := time.Now().Add(limit); ; time.Sleep(time.Millisecond) {
		stats := heapranges.ReadMemoryStats()
		used := stats.Live.Records + stats.Live.Tables + stats.Live.Queues + stats.Live.Snapshots + stats.PendingBytes +
			stats.Lost.Retirement + stats.Lost.Reclaim + stats.Lost.Table + stats.Lost.SlabTail
		if stats.MappedBytes >= used+needed {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
	}
}

// LoweringHookPoints returns the number of runtime hook points that the build counts in the
// "instrumented.propagation" metric. It is 0 in a build whose runtime is not woven.
func LoweringHookPoints() uint64 {
	if knobs.LoweringHookPoints == nil {
		return 0
	}
	return knobs.LoweringHookPoints()
}

// Gate returns the state of the gate: 0 is armed, 1 is live, 2 is off, and 3 is tripped.
func Gate() uint32 {
	if knobs.Gate == nil {
		return 2
	}
	return knobs.Gate()
}

// SetGate forces the state of the gate.
func SetGate(state uint32) {
	if knobs.SetGate != nil {
		knobs.SetGate(state)
	}
}

// GoroutineSize returns the size of the goroutine structure of the runtime, and the size of the word that this
// module adds to it. Both are 0 in a build whose runtime is not woven.
func GoroutineSize() (structure, word uintptr) {
	if knobs.GoroutineSize == nil {
		return 0, 0
	}
	return knobs.GoroutineSize()
}
