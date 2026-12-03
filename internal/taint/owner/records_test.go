// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestRecordBoundsWithFakeBackend(t *testing.T) {
	previous := config.TruncationMaxValue
	config.TruncationMaxValue = 3
	t.Cleanup(func() { config.TruncationMaxValue = previous })
	f := fake()
	table := newTable(1, f.backend())
	owner := table.start(1)
	data := []byte("source")
	p := unsafe.Pointer(&data[0]) //nolint:gosec // The test keeps data live through the call.
	f.acceptSet.Store(false)
	initial := telemetry.TaintDropped[telemetry.TaintSetRefused].Load()
	for i := 0; i < 1000; i++ {
		if table.addSource(owner, p, uintptr(len(data)), heapranges.Immutable, constants.OriginHttpRequestPath, "name", "éééé") {
			t.Fatal("refused set succeeded")
		}
	}
	s := &table.slots[0]
	if s.recordCount != 0 || s.arenaUsed != 0 || telemetry.TaintDropped[telemetry.TaintSetRefused].Load()-initial != 1000 {
		t.Fatal("refused sets used record space or were not counted")
	}
	f.acceptSet.Store(true)
	for i := 0; i < 256; i++ {
		if !table.addSource(owner, p, uintptr(len(data)), heapranges.Immutable, constants.OriginHttpRequestPath, "name", "éééé") {
			t.Fatalf("record %d refused", i)
		}
	}
	result, ok := s.source(0)
	if !ok || result.Value != "ééé" || result.Truncated.String() != "right" {
		t.Fatalf("truncated source = %+v", result)
	}
	full := telemetry.TaintDropped[telemetry.RegistryFull].Load()
	if !table.addSource(owner, p, uintptr(len(data)), heapranges.Immutable, constants.OriginHttpRequestPath, "name", "value") || f.lastOrigin.Load() != 0 || telemetry.TaintDropped[telemetry.RegistryFull].Load()-full != 1 {
		t.Fatal("record limit did not produce an unknown origin")
	}
	table.finish(1)

	config.TruncationMaxValue = 65536
	owner = table.start(2)
	full = telemetry.TaintDropped[telemetry.RegistryFull].Load()
	large := strings.Repeat("a", 65536)
	if !table.addSource(owner, p, uintptr(len(data)), heapranges.Immutable, constants.OriginHttpRequestPath, "x", large) || f.lastOrigin.Load() != 0 || telemetry.TaintDropped[telemetry.RegistryFull].Load()-full != 1 {
		t.Fatal("arena limit did not produce an unknown origin")
	}
	if s.recordCount != 0 || s.arenaUsed != 0 {
		t.Fatal("arena limit used record space")
	}
	table.finish(2)
}

func TestAttributionUsesOnlyTheCurrentOwner(t *testing.T) {
	previous := config.MaxRangeCount
	config.MaxRangeCount = 10
	t.Cleanup(func() { config.MaxRangeCount = previous })
	f := fake()
	table := newTable(2, f.backend())
	a, b := table.start(1), table.start(2)
	data := []byte("example")
	p := unsafe.Pointer(&data[0]) //nolint:gosec // The test keeps data live through the call.
	if !table.addSource(a, p, uintptr(len(data)), heapranges.Immutable, constants.OriginHttpRequestPath, "path", "example") {
		t.Fatal("source refused")
	}
	f.rangeData = []heapranges.Range{
		{Off: 0, Len: 2, Origin: heapranges.Origin(a)},
		{Off: 2, Len: 2, Origin: heapranges.Origin(b)},
		{Off: 4, Len: 2, Origin: 0},
		{Off: 6, Len: 2, Origin: heapranges.Origin(a), Flags: 1},
	}
	parts := table.attribute(a, p, uintptr(len(data)), nil)
	if len(parts) != 4 || !parts[0].Known || parts[0].Source.Value != "example" || parts[1].Known || parts[2].Known || parts[3].Known {
		t.Fatalf("attribution = %+v", parts)
	}
	table.finish(1)
	if parts[0].Source.Value != "example" {
		t.Fatal("source changed after cleanup")
	}
	if len(table.attribute(a, p, uintptr(len(data)), nil)) != 0 {
		t.Fatal("stale owner was accepted")
	}
	a = table.start(3)
	if !table.addSource(a, p, uintptr(len(data)), heapranges.Immutable, constants.OriginHttpRequestPath, "path", "example") {
		t.Fatal("source refused")
	}
	f.rangeData = make([]heapranges.Range, 70)
	for i := range f.rangeData {
		f.rangeData[i] = heapranges.Range{Off: uint32(i), Len: 1, Origin: heapranges.Origin(a)}
	}
	parts = table.attribute(a, p, 70, nil)
	if len(parts) != 10 || parts[9].Known || parts[9].Range.Off != 9 || parts[9].Range.Len != 61 {
		t.Fatalf("bounded attribution = %+v", parts)
	}
	table.finish(3)
	table.finish(2)
}
