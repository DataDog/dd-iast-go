// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"fmt"
	"runtime/debug"
	"slices"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func exerciseSweepFixture() string {
	if !heapranges.Enabled() || knobs.SweepFixtureReset == nil || knobs.SweepFixtureRun == nil || knobs.SweepFixtureEntries == nil || knobs.RetireTotals == nil || knobs.RecordCounts == nil || knobs.ReclaimRound == nil || knobs.PauseReclaimer == nil || knobs.ClearHooksOff == nil {
		return "sweep fixture unavailable"
	}
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	knobs.PauseReclaimer(true)
	defer knobs.PauseReclaimer(false)
	var entries, after [1024]uint32
	for round := 0; round < 3; round++ {
		knobs.ReclaimRound()
		_, popped, _ := knobs.RecordCounts()
		if !knobs.SweepFixtureReset() {
			return fmt.Sprintf("round %d: reset failed", round)
		}
		_, poppedAfter, _ := knobs.RecordCounts()
		if round > 0 && poppedAfter-popped < 1024 {
			return fmt.Sprintf("round %d: reused %d records", round, poppedAfter-popped)
		}
		base := knobs.SweepFixtureEntries(&entries)
		if base == 0 || knobs.SweepFixtureReset() {
			return fmt.Sprintf("round %d: fixture not attached or accepted a second reset", round)
		}
		seen := make(map[uint32]bool, len(entries))
		for _, entry := range entries {
			if entry == 0 || seen[entry] {
				return fmt.Sprintf("round %d: records are not distinct", round)
			}
			seen[entry] = true
		}
		retired, lost := knobs.RetireTotals()
		if round == 0 {
			knobs.ClearHooksOff(1)
			knobs.SweepFixtureRun()
			knobs.ClearHooksOff(0)
			if current := knobs.SweepFixtureEntries(&after); current != base || after != entries {
				return "disabled hook changed the fixture"
			}
			r, l := knobs.RetireTotals()
			if r != retired || l != lost {
				return "disabled hook retired entries"
			}
		}
		knobs.SweepFixtureRun()
		r, l := knobs.RetireTotals()
		if current := knobs.SweepFixtureEntries(&after); current != 0 || r-retired != 1024 || l != lost || slices.ContainsFunc(after[:], func(e uint32) bool { return e != 0 }) {
			return fmt.Sprintf("round %d: base=%d retired=%d lost=%d", round, current, r-retired, l-lost)
		}
	}
	knobs.ReclaimRound()
	return ""
}
