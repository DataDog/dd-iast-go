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
)

func TestPartialSetCannotReuseOrigin(t *testing.T) {
	f := fake()
	backend := f.backend()
	calls := 0
	backend.set = func(_ unsafe.Pointer, _ uintptr, origin heapranges.Origin, _ heapranges.Kind) heapranges.SetResult {
		calls++
		if calls == 1 {
			f.rangeData = []heapranges.Range{{Off: 4, Len: 4, Origin: origin}}
			return heapranges.SetPartial
		}
		return heapranges.SetComplete
	}
	partialBefore := telemetry.TaintDropped[telemetry.TaintSetPartial].Load()
	table := newTable(1, backend)
	owner := table.start(1)
	first, second := []byte("first123"), []byte("second12")
	p := unsafe.Pointer(&first[0])  //nolint:gosec // The test keeps the slice live.
	q := unsafe.Pointer(&second[0]) //nolint:gosec // The test keeps the slice live.
	if table.addSource(owner, p, 8, heapranges.Immutable, constants.OriginHttpRequestPath, "first", string(first)) {
		t.Fatal("partial set reported success")
	}
	if !table.addSource(owner, q, 8, heapranges.Immutable, constants.OriginHttpRequestPath, "second", string(second)) {
		t.Fatal("second source was refused")
	}
	got := table.attribute(owner, p, 8, nil)
	if len(got) != 1 || !got[0].Known || got[0].Source.Name != "first" || got[0].Source.Value != string(first) {
		t.Fatalf("a partial label lost its source: %+v", got)
	}
	if table.slots[0].recordCount != 2 || telemetry.TaintDropped[telemetry.TaintSetPartial].Load()-partialBefore != 1 {
		t.Fatal("partial record or counter not retained")
	}
	table.finish(1)
}
