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

func TestSourceNameAndValueLimits(t *testing.T) {
	name := strings.Repeat("a", 255) + "é" + "tail"
	if got := namePrefix(name); got != strings.Repeat("a", 255) {
		t.Fatalf("name prefix = %q", got)
	}
	if got, truncated := valuePrefix("éé", 3); got != "éé" || truncated {
		t.Fatalf("value prefix = %q, truncated = %t", got, truncated)
	}
	backend := fake()
	table := newTable(1, backend.backend())
	owner := table.start(1)
	data := []byte("valid")
	p := unsafe.Pointer(&data[0]) //nolint:gosec // The test keeps data live through the call.
	for _, tc := range []struct {
		p unsafe.Pointer
		n uintptr
	}{
		{nil, 2}, {p, 1}, {p, 64*1024 + 1},
	} {
		if table.addSource(owner, tc.p, tc.n, heapranges.Immutable, constants.OriginHttpRequestPath, "", "") {
			t.Fatal("invalid source was accepted")
		}
	}
	if backend.sets.Load() != 0 {
		t.Fatal("invalid source reached the backend")
	}
	if _, ok := table.slots[0].source(0); ok {
		t.Fatal("missing record was accepted")
	}
	table.finish(1)
}

func TestAttributionRespectsBusyAndZeroLimits(t *testing.T) {
	previous := config.MaxRangeCount
	t.Cleanup(func() { config.MaxRangeCount = previous })
	backend := fake()
	table := newTable(1, backend.backend())
	owner := table.start(1)
	data := []byte("value")
	p := unsafe.Pointer(&data[0]) //nolint:gosec // The test keeps data live through the call.
	backend.rangeData = []heapranges.Range{{Off: 0, Len: 5}}
	config.MaxRangeCount = 0
	if len(table.attribute(owner, p, uintptr(len(data)), nil)) != 0 {
		t.Fatal("zero range limit returned attribution")
	}
	config.MaxRangeCount = 1
	s := &table.slots[0]
	s.mu.Lock()
	before := telemetry.TaintDropped[telemetry.OwnerBusy].Load()
	parts := table.attribute(owner, p, uintptr(len(data)), nil)
	s.mu.Unlock()
	if len(parts) != 0 || telemetry.TaintDropped[telemetry.OwnerBusy].Load() != before+1 {
		t.Fatal("busy owner returned attribution or was not counted")
	}
	table.finish(1)
}

func TestIsTaintedFindsOwnedRangesPastAttributionLimit(t *testing.T) {
	previous := config.MaxRangeCount
	config.MaxRangeCount = 1
	t.Cleanup(func() { config.MaxRangeCount = previous })
	backend := fake()
	table := newTable(2, backend.backend())
	owner, other := table.start(1), table.start(2)
	data := []byte("value")
	p := unsafe.Pointer(&data[0]) //nolint:gosec // The test keeps data live through the call.
	if !table.addSource(owner, p, uintptr(len(data)), heapranges.Immutable, constants.OriginHttpRequestPath, "name", "value") {
		t.Fatal("source refused")
	}
	backend.rangeData = []heapranges.Range{
		{Off: 0, Len: 1, Origin: heapranges.Origin(other)},
		{Off: 1, Len: 1, Origin: heapranges.Origin(owner)},
	}
	if !table.isTainted(owner, p, uintptr(len(data))) {
		t.Fatal("owned range past the attribution limit was missed")
	}
	backend.rangeData = []heapranges.Range{{Off: 0, Len: 1, Origin: heapranges.Origin(owner)}}
	isTaintedAllocs := testing.AllocsPerRun(100, func() { table.isTainted(owner, p, uintptr(len(data))) })
	attributeAllocs := testing.AllocsPerRun(100, func() { table.attribute(owner, p, uintptr(len(data)), nil) })
	if isTaintedAllocs >= attributeAllocs {
		t.Fatalf("isTainted allocated %v times; attribution allocated %v", isTaintedAllocs, attributeAllocs)
	}
	backend.rangeData = []heapranges.Range{
		{Origin: heapranges.Origin(other)},
		{Origin: heapranges.Origin(owner), Flags: 1},
		{Origin: heapranges.Origin(uint64(owner) | 1<<46)},
	}
	if table.isTainted(owner, p, uintptr(len(data))) {
		t.Fatal("foreign, conflicting or missing source was accepted")
	}
	table.finish(1)
	if table.isTainted(owner, p, uintptr(len(data))) {
		t.Fatal("stale owner was accepted")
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

func TestSensitiveSourceSetsTheSensitiveBit(t *testing.T) {
	f := fake()
	table := newTable(1, f.backend())
	owner := table.start(1)
	defer table.finish(1)
	data := []byte("source")
	p := unsafe.Pointer(&data[0]) //nolint:gosec // The test keeps data live through the call.
	for _, source := range []struct {
		name, value string
		sensitive   bool
	}{
		{"id", "42", false},
		{"password", "42", true},
		{"api_key", "42", true},
		{"note", "Bearer abc.def", true},
		{"note", "bear", false},
	} {
		if !table.addSource(owner, p, uintptr(len(data)), heapranges.Immutable, constants.OriginHttpRequestParameter, source.name, source.value) {
			t.Fatalf("source %q refused", source.name)
		}
		label := heapranges.Origin(f.lastOrigin.Load())
		if got := label&sensitiveOrigin != 0; got != source.sensitive || label.Owner() != owner {
			t.Errorf("source %q=%q: label %#x, sensitive %v, want %v", source.name, source.value, label, got, source.sensitive)
		}
	}
	namePattern, valuePattern := config.RedactionNamePattern, config.RedactionValuePattern
	config.RedactionNamePattern, config.RedactionValuePattern = nil, nil
	t.Cleanup(func() { config.RedactionNamePattern, config.RedactionValuePattern = namePattern, valuePattern })
	if !table.addSource(owner, p, uintptr(len(data)), heapranges.Immutable, constants.OriginHttpRequestParameter, "password", "Bearer abc.def") || heapranges.Origin(f.lastOrigin.Load())&sensitiveOrigin != 0 {
		t.Error("a source is sensitive with no redaction pattern")
	}
}
