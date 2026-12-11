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

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

// Available reports whether the build is woven, so that the controls have an effect.
func Available() bool {
	return knobs.SnapshotsOff != nil && knobs.MakeRecord != nil && knobs.PauseRefiller != nil &&
		knobs.PauseReclaimer != nil && knobs.ReadySlabs != nil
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
		deadline := time.Now().Add(5 * time.Second)
		for knobs.ReadySlabs() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
	}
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
