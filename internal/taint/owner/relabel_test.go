// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"context"
	"sync"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner/internal/knobs"
)

func TestRelabelOnlyFromCoarseOrigins(t *testing.T) {
	f := fake()
	f.track(nil)
	table := newTable(2, f.backend())
	owner, other := table.start(1), table.start(2)
	s := &table.slots[0]
	value := func(text string, origin constants.Origin, of heapranges.Owner) unsafe.Pointer {
		p := bytesStart([]byte(text))
		if origin != 0 && !table.addSource(of, p, uintptr(len(text)), heapranges.Immutable, origin, "", text) {
			t.Fatalf("cannot label %q", text)
		}
		return p
	}
	sourceOf := func(p unsafe.Pointer) model.Source {
		label, ok := f.label(p)
		if !ok || label.Owner() != owner {
			return model.Source{}
		}
		source, _ := s.source(uint8(uint64(label) >> 46 & 0xff))
		return source
	}
	for _, tc := range []struct {
		from, to, want constants.Origin
	}{
		{constants.OriginHttpRequestQuery, constants.OriginHttpRequestParameter, constants.OriginHttpRequestParameter},
		{constants.OriginHttpRequestBody, constants.OriginHttpRequestParameter, constants.OriginHttpRequestParameter},
		{constants.OriginHttpRequestHeader, constants.OriginHttpRequestCookieValue, constants.OriginHttpRequestCookieValue},
		{constants.OriginHttpRequestPath, constants.OriginHttpRequestPathParameter, constants.OriginHttpRequestPathParameter},
		{constants.OriginHttpRequestBody, constants.OriginHttpRequestMultipartParameter, constants.OriginHttpRequestMultipartParameter},
		// An origin that the accessor cannot return, and a value that already has a specific origin.
		{constants.OriginHttpRequestHeader, constants.OriginHttpRequestParameter, constants.OriginHttpRequestHeader},
		{constants.OriginHttpRequestUri, constants.OriginHttpRequestPathParameter, constants.OriginHttpRequestUri},
		{constants.OriginHttpRequestQuery, constants.OriginHttpRequestCookieValue, constants.OriginHttpRequestQuery},
		{constants.OriginHttpRequestParameter, constants.OriginHttpRequestParameter, constants.OriginHttpRequestParameter},
		{constants.OriginHttpRequestQuery, constants.OriginHttpRequestHeader, constants.OriginHttpRequestQuery},
		{constants.OriginHttpRequestQuery, constants.OriginHttpRequestMultipartParameter, constants.OriginHttpRequestQuery},
		{constants.OriginHttpRequestMultipartParameter, constants.OriginHttpRequestParameter, constants.OriginHttpRequestMultipartParameter},
	} {
		p := value("value", tc.from, owner)
		records := s.recordCount
		table.relabel(owner, p, 5, tc.to, "key")
		got := sourceOf(p)
		changed := tc.from != tc.want
		if got.Origin != tc.want || (got.Name == "key") != changed || got.Value != "value" || (s.recordCount != records) != changed {
			t.Fatalf("%v relabelled to %v: source %+v, %d new records", tc.from, tc.to, got, s.recordCount-records)
		}
		if changed {
			for range 1000 {
				table.relabel(owner, p, 5, tc.to, "key")
			}
			if s.recordCount != records+1 {
				t.Fatalf("repeated calls made %d records", s.recordCount-records)
			}
		}
	}

	records, sets := s.recordCount, f.sets.Load()
	missing := telemetry.TaintDropped[telemetry.OwnerNotFound].Load()
	clean := value("clean", 0, owner)
	table.relabel(owner, clean, 5, constants.OriginHttpRequestParameter, "key")
	table.relabel(heapranges.NoOwner, clean, 5, constants.OriginHttpRequestParameter, "key")
	if telemetry.TaintDropped[telemetry.OwnerNotFound].Load() != missing {
		t.Fatal("a clean value with no owner was counted")
	}
	foreign := value("other", constants.OriginHttpRequestQuery, other)
	table.relabel(owner, foreign, 5, constants.OriginHttpRequestParameter, "key")
	query := value("query", constants.OriginHttpRequestQuery, owner)
	sets++
	table.relabel(heapranges.NoOwner, query, 5, constants.OriginHttpRequestParameter, "key")
	if telemetry.TaintDropped[telemetry.OwnerNotFound].Load()-missing != 1 {
		t.Fatal("a labelled value with no owner was not counted once")
	}
	label, _ := f.label(query)
	f.rangeData = []heapranges.Range{{Len: 2, Origin: label}, {Off: 2, Len: 3, Origin: label}}
	table.relabel(owner, query, 5, constants.OriginHttpRequestParameter, "key")
	f.rangeData = []heapranges.Range{{Len: 4, Origin: label}}
	table.relabel(owner, query, 5, constants.OriginHttpRequestParameter, "key")
	f.rangeData = []heapranges.Range{{Len: 5, Origin: label, Flags: 1}}
	table.relabel(owner, query, 5, constants.OriginHttpRequestParameter, "key")
	f.rangeData = []heapranges.Range{{Len: 5}}
	table.relabel(owner, query, 5, constants.OriginHttpRequestParameter, "key")
	f.rangeData = nil
	if s.recordCount != records+1 || f.sets.Load() != sets+1 {
		t.Fatalf("a clean, foreign, mixed, partial, conflicting or unknown value was relabelled: %d records, %d labels", s.recordCount-records, f.sets.Load()-sets)
	}

	// A value that the body gave in several reads has several adjacent ranges with the label of the body.
	body := value("body!", constants.OriginHttpRequestBody, owner)
	records, sets = records+1, sets+1
	label, _ = f.label(body)
	for name, ranges := range map[string][]heapranges.Range{
		"gap":           {{Len: 2, Origin: label}, {Off: 3, Len: 2, Origin: label}},
		"short":         {{Len: 2, Origin: label}, {Off: 2, Len: 2, Origin: label}},
		"late start":    {{Off: 1, Len: 2, Origin: label}, {Off: 3, Len: 2, Origin: label}},
		"second source": {{Len: 2, Origin: label}, {Off: 2, Len: 3, Origin: label + 1<<46}},
		"conflict":      {{Len: 2, Origin: label}, {Off: 2, Len: 3, Origin: label, Flags: 1}},
		"other request": {{Len: 2, Origin: label}, {Off: 2, Len: 3, Origin: heapranges.Origin(uint64(other) | uint64(label)&^uint64(owner))}},
	} {
		f.rangeData = ranges
		table.relabel(owner, body, 5, constants.OriginHttpRequestMultipartParameter, "key")
		if s.recordCount != records+1 || f.sets.Load() != sets+1 {
			t.Fatalf("%s: a value that the body does not cover in adjacent ranges was relabelled", name)
		}
	}
	f.rangeData = []heapranges.Range{{Len: 2, Origin: label}, {Off: 2, Len: 1, Origin: label}, {Off: 3, Len: 2, Origin: label}}
	table.relabel(owner, body, 5, constants.OriginHttpRequestMultipartParameter, "field")
	f.rangeData = nil
	if got := sourceOf(body); got.Origin != constants.OriginHttpRequestMultipartParameter || got.Name != "field" || got.Value != "body!" || s.recordCount != records+2 {
		t.Fatalf("adjacent ranges of the body: source %+v, %d new records", got, s.recordCount-records-1)
	}
	records, sets = records+1, sets+1

	s.mu.Lock()
	busy := telemetry.TaintDropped[telemetry.OwnerBusy].Load()
	table.relabel(owner, query, 5, constants.OriginHttpRequestParameter, "key")
	s.mu.Unlock()
	if s.recordCount != records+1 || telemetry.TaintDropped[telemetry.OwnerBusy].Load()-busy != 1 {
		t.Fatal("a busy slot relabelled the value, or did not count it")
	}
	table.finish(1)
	table.finish(2)
}

func TestConcurrentRelabelMakesOneRecord(t *testing.T) {
	f := fake()
	f.track(nil)
	table := newTable(1, f.backend())
	owner := table.start(1)
	s := &table.slots[0]
	for round := range 200 {
		text := []byte("value")
		p := bytesStart(text)
		if !table.addSource(owner, p, 5, heapranges.Immutable, constants.OriginHttpRequestQuery, "", "value") {
			t.Fatal("cannot label the value")
		}
		// Each round uses 2 records: stop before the records are full.
		if round == 100 {
			table.finish(1)
			owner = table.start(uint64(round))
			if !table.addSource(owner, p, 5, heapranges.Immutable, constants.OriginHttpRequestQuery, "", "value") {
				t.Fatal("cannot label the value")
			}
		}
		records := s.recordCount
		var group sync.WaitGroup
		start := make(chan struct{})
		for range 16 {
			group.Add(1)
			go func() {
				defer group.Done()
				<-start
				table.relabel(owner, p, 5, constants.OriginHttpRequestParameter, "key")
			}()
		}
		close(start)
		group.Wait()
		if s.recordCount != records+1 {
			t.Fatalf("round %d: %d records for one value", round, s.recordCount-records)
		}
	}
}

func TestSourceEntryPointsWithNoLiveOwner(t *testing.T) {
	value := []byte("value")
	p := bytesStart(value)
	// Taint tracking is off in this process: the entry points return before they look for an owner.
	LabelBody(p, p, 5)
	LabelBody(nil, p, 5)
	Relabel(context.Background(), p, 5, constants.OriginHttpRequestParameter, "key")
	Relabel(context.Background(), nil, 5, constants.OriginHttpRequestParameter, "key")

	f := fake()
	f.track(nil)
	table := newTable(1, f.backend())
	owner := table.start(1)
	if !table.addSource(owner, p, 5, heapranges.Immutable, constants.OriginHttpRequestQuery, "", "value") {
		t.Fatal("cannot label the value")
	}
	r, _ := requestBody(t)
	table.finish(1)
	sets := f.sets.Load()
	table.relabel(owner, p, 5, constants.OriginHttpRequestParameter, "key")
	table.registerBody(owner, r.Body)
	if f.sets.Load() != sets || table.slots[0].bodyAddr.Load() != 0 || table.slots[0].recordCount != 0 {
		t.Fatal("an owner that ended relabelled a value or registered a body")
	}
}

func TestUsageKnob(t *testing.T) {
	previous := globalTable.Swap(nil)
	t.Cleanup(func() { globalTable.Store(previous) })
	if records, arena := knobs.Usage(); records != 0 || arena != 0 {
		t.Fatalf("usage with no owner table = %d records, %d bytes", records, arena)
	}
	table := newTable(2, fake().backend())
	globalTable.Store(table)
	owner := table.start(1)
	value := []byte("value")
	for range 2 {
		if !table.addSource(owner, bytesStart(value), 5, heapranges.Immutable, constants.OriginHttpRequestQuery, "n", "value") {
			t.Fatal("cannot label the value")
		}
	}
	if records, arena := knobs.Usage(); records != 2 || arena != 12 {
		t.Fatalf("usage = %d records, %d bytes, want 2 and 12", records, arena)
	}
	table.finish(1)
}
