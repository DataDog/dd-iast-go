// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner/internal/knobs"
)

func TestOwnerTelemetryCounters(t *testing.T) {
	clearTestHooks(t)
	before := make([]uint64, len(telemetry.TaintDropped))
	for i := range before {
		before[i] = telemetry.TaintDropped[i].Load()
	}
	f := fake()
	table := newTable(1, f.backend())
	f.acceptStart.Store(false)
	table.start(1)
	f.acceptStart.Store(true)
	f.acceptAttach.Store(false)
	owner := table.start(2)
	table.start(3)
	data := []byte("data")
	p := unsafe.Pointer(&data[0]) //nolint:gosec // The test keeps data live through the call.
	f.acceptSet.Store(false)
	table.addSource(owner, p, 4, heapranges.Immutable, constants.OriginHttpRequestPath, "", "data")
	f.acceptSet.Store(true)
	set := table.backend.set
	table.backend.set = func(_ unsafe.Pointer, _ uintptr, _ heapranges.Origin, _ heapranges.Kind) heapranges.SetResult {
		return heapranges.SetPartial
	}
	table.addSource(owner, p, 4, heapranges.Immutable, constants.OriginHttpRequestPath, "", "data")
	table.backend.set = set
	s := &table.slots[0]
	s.mu.Lock()
	table.addSource(owner, p, 4, heapranges.Immutable, constants.OriginHttpRequestPath, "", "data")
	s.mu.Unlock()
	table.slots[0].recordCount = 256
	table.addSource(owner, p, 4, heapranges.Immutable, constants.OriginHttpRequestPath, "", "data")
	table.finish(2)
	knobs.StartStep = func(step int) {
		if step == 5 {
			table.finish(4)
		}
	}
	table.start(4)
	knobs.StartStep = nil
	for _, reason := range []int{telemetry.OwnerTableFull, telemetry.OwnerStartRefused, telemetry.OwnerFinishedDuringStart, telemetry.OwnerBusy, telemetry.RegistryFull, telemetry.TaintSetRefused, telemetry.TaintSetPartial} {
		if got := telemetry.TaintDropped[reason].Load() - before[reason]; got != 1 {
			t.Errorf("reason %s = %d, want 1", telemetry.TaintDropReasons[reason], got)
		}
	}
	if got := telemetry.TaintDropped[telemetry.SnapshotUnavailable].Load() - before[telemetry.SnapshotUnavailable]; got != 2 {
		t.Errorf("snapshot failures = %d, want 2", got)
	}
}
