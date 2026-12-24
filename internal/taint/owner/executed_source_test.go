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

func droppedTaint() [len(telemetry.TaintDropped)]uint64 {
	var counts [len(telemetry.TaintDropped)]uint64
	for i := range counts {
		counts[i] = telemetry.TaintDropped[i].Load()
	}
	return counts
}

// sourceCalls are the 2 entry points that count one source execution for each call.
func sourceCalls(table *table) map[string]func(owner heapranges.Owner, p unsafe.Pointer, n uintptr) {
	return map[string]func(owner heapranges.Owner, p unsafe.Pointer, n uintptr){
		"accessor": func(owner heapranges.Owner, p unsafe.Pointer, n uintptr) {
			table.relabel(owner, p, n, constants.OriginHttpRequestParameter, "key")
		},
		"manual source": func(owner heapranges.Owner, p unsafe.Pointer, n uintptr) {
			table.addManualSource(owner, p, n, heapranges.Immutable, constants.OriginHttpRequestParameter, "key", "")
		},
	}
}

func TestSourceCallCountDoesNotDependOnTheLabel(t *testing.T) {
	const origin = constants.OriginHttpRequestParameter
	text := []byte("value")
	p := bytesStart(text)
	for name, prepare := range map[string]func(*testing.T, *fakeBackend, *table, heapranges.Owner) (unsafe.Pointer, uintptr){
		"1 byte": func(*testing.T, *fakeBackend, *table, heapranges.Owner) (unsafe.Pointer, uintptr) { return p, 1 },
		"empty":  func(*testing.T, *fakeBackend, *table, heapranges.Owner) (unsafe.Pointer, uintptr) { return nil, 0 },
		"too long": func(*testing.T, *fakeBackend, *table, heapranges.Owner) (unsafe.Pointer, uintptr) {
			return p, maxSourceValue + 1
		},
		"no label": func(*testing.T, *fakeBackend, *table, heapranges.Owner) (unsafe.Pointer, uintptr) { return p, 5 },
		"already a parameter": func(t *testing.T, _ *fakeBackend, table *table, owner heapranges.Owner) (unsafe.Pointer, uintptr) {
			if !table.addSource(owner, p, 5, heapranges.Immutable, origin, "key", "value") {
				t.Fatal("cannot label the value")
			}
			return p, 5
		},
		"records full": func(t *testing.T, _ *fakeBackend, table *table, owner heapranges.Owner) (unsafe.Pointer, uintptr) {
			for range len(table.slots[0].records) {
				if !table.addSource(owner, p, 5, heapranges.Immutable, constants.OriginHttpRequestQuery, "", "value") {
					t.Fatal("cannot fill the records")
				}
			}
			return p, 5
		},
		"label refused": func(_ *testing.T, f *fakeBackend, _ *table, _ heapranges.Owner) (unsafe.Pointer, uintptr) {
			f.acceptSet.Store(false)
			return p, 5
		},
		// The test holds the slot lock during the calls of this case.
		"owner busy": func(t *testing.T, _ *fakeBackend, table *table, owner heapranges.Owner) (unsafe.Pointer, uintptr) {
			if !table.addSource(owner, p, 5, heapranges.Immutable, constants.OriginHttpRequestQuery, "", "value") {
				t.Fatal("cannot label the value")
			}
			return p, 5
		},
	} {
		for call := range sourceCalls(nil) {
			t.Run(name+"/"+call, func(t *testing.T) {
				f := fake()
				f.track(nil)
				table := newTable(1, f.backend())
				owner := table.start(1)
				q, n := prepare(t, f, table, owner)
				before := executedSources()
				run := sourceCalls(table)[call]
				if name == "owner busy" {
					s := &table.slots[0]
					s.mu.Lock()
					run(owner, q, n)
					run(owner, q, n)
					s.mu.Unlock()
				} else {
					run(owner, q, n)
					run(owner, q, n)
				}
				after := executedSources()
				for candidate, count := range after {
					want := uint64(0)
					if candidate == origin {
						want = 2
					}
					if count-before[candidate] != want {
						t.Errorf("2 calls added %d to the executed sources of %v, want %d", count-before[candidate], candidate, want)
					}
				}
			})
		}
	}
}

func TestSourceCallWithNoLiveOwnerIsNotCounted(t *testing.T) {
	text := []byte("value")
	p := bytesStart(text)
	for call := range sourceCalls(nil) {
		t.Run(call, func(t *testing.T) {
			f := fake()
			f.track(nil)
			table := newTable(1, f.backend())
			ended := table.start(1)
			table.finish(1)
			// The slot of the owner that ended has a new owner: the old handle must not count for it.
			live := table.start(2)
			sources, dropped := executedSources(), droppedTaint()
			for _, owner := range []heapranges.Owner{heapranges.NoOwner, ended} {
				sourceCalls(table)[call](owner, p, 1)
				sourceCalls(table)[call](owner, nil, 0)
				if call == "accessor" {
					// A value with no label: an accessor returns it for data that the application built.
					sourceCalls(table)[call](owner, p, 5)
				}
			}
			for origin, count := range executedSources() {
				if count != sources[origin] {
					t.Errorf("calls with no live owner added %d to the executed sources of %v", count-sources[origin], origin)
				}
			}
			if got := droppedTaint(); got != dropped {
				t.Errorf("calls with no live owner, on values that cannot have a label, changed the drop counters from %v to %v", dropped, got)
			}

			// A value that can have a label is a lost label: the drop counters get it, as before.
			if !table.addSource(live, p, 5, heapranges.Immutable, constants.OriginHttpRequestQuery, "", "value") {
				t.Fatal("cannot label the value")
			}
			sourceCalls(table)[call](heapranges.NoOwner, p, 5)
			sourceCalls(table)[call](ended, p, 5)
			got := droppedTaint()
			if got[telemetry.OwnerNotFound]-dropped[telemetry.OwnerNotFound] != 1 || got[telemetry.OwnerStale]-dropped[telemetry.OwnerStale] != 1 {
				t.Errorf("a labelled value with no owner, then with an owner that ended, changed the drop counters from %v to %v", dropped, got)
			}
			for origin, count := range executedSources() {
				if count != sources[origin] {
					t.Errorf("calls with no live owner added %d to the executed sources of %v", count-sources[origin], origin)
				}
			}
			table.finish(2)
		})
	}
}

func TestBodyIsCountedOnceForEachRequest(t *testing.T) {
	f := fake()
	table := newTable(1, f.backend())
	s := &table.slots[0]
	buffer := []byte("0123456789")
	bodies := func() uint64 { return executedSources()[constants.OriginHttpRequestBody] }
	start := func(id uint64) unsafe.Pointer {
		owner := table.start(id)
		r, receiver := requestBody(t)
		table.registerBody(owner, r.Body)
		t.Cleanup(func() { _ = r.Body.Close() })
		return receiver
	}
	check := func(name string, before, want uint64) {
		t.Helper()
		if got := bodies() - before; got != want {
			t.Errorf("%s: %d body sources counted, want %d", name, got, want)
		}
	}

	before := bodies()
	receiver := start(1)
	check("before the first read", before, 0)
	for range 3 {
		table.labelBody(receiver, bytesStart(buffer), 4)
	}
	check("3 reads", before, 1)
	table.finish(1)
	table.labelBody(receiver, bytesStart(buffer), 4)
	check("a read after the request ended", before, 1)

	// The same slot counts again for its next request.
	before = bodies()
	receiver = start(2)
	owner := heapranges.OwnerOf(0, s.state.Load()&generationMask)
	for range len(s.records) {
		if !table.addSource(owner, bytesStart(buffer), 4, heapranges.Immutable, constants.OriginHttpRequestPath, "", "v") {
			t.Fatal("cannot fill the records")
		}
	}
	table.labelBody(receiver, bytesStart(buffer), 4)
	table.labelBody(receiver, bytesStart(buffer), 4)
	check("2 reads with no free record", before, 1)
	table.finish(2)

	before = bodies()
	receiver = start(3)
	s.mu.Lock()
	table.labelBody(receiver, bytesStart(buffer), 4)
	s.mu.Unlock()
	check("a first read while the owner is busy", before, 1)
	table.labelBody(receiver, bytesStart(buffer), 4)
	check("the next read", before, 1)
	table.finish(3)
}

// A wrapper is the hook of a function that calls a second hooked accessor: that accessor counts the call when
// the goroutine has a live owner.
func TestWrapperCallIsCountedOnlyWhenTheInnerAccessorDidNotCount(t *testing.T) {
	const origin = constants.OriginHttpRequestPathParameter
	f := fake()
	f.track(nil)
	table := newTable(3, f.backend())
	ended := table.start(1)
	table.finish(1)
	owner, other := table.start(2), table.start(3)
	text := []byte("value")
	p := bytesStart(text)
	for _, tc := range []struct {
		name         string
		owner, inner heapranges.Owner
		want         uint64
	}{
		{"the goroutine has the owner of the request", owner, owner, 0},
		{"the goroutine has no owner", owner, heapranges.NoOwner, 1},
		{"the goroutine has an owner that ended", owner, ended, 1},
		{"the goroutine has the live owner of another request", owner, other, 0},
		{"the request has no owner", heapranges.NoOwner, other, 0},
		{"the request has an owner that ended", ended, heapranges.NoOwner, 0},
	} {
		before, dropped := executedSources(), droppedTaint()
		table.relabelAfter(tc.owner, tc.inner, p, 5, origin, "key")
		for candidate, count := range executedSources() {
			want := uint64(0)
			if candidate == origin {
				want = tc.want
			}
			if count-before[candidate] != want {
				t.Errorf("%s: the call added %d to the executed sources of %v, want %d", tc.name, count-before[candidate], candidate, want)
			}
		}
		if got := droppedTaint(); got != dropped {
			t.Errorf("%s: a call on a value with no label changed the drop counters from %v to %v", tc.name, dropped, got)
		}
	}
	table.finish(2)
	table.finish(3)
}
