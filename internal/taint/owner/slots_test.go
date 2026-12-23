// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner/internal/knobs"
)

type fakeBackend struct {
	enabled      atomic.Bool
	acceptStart  atomic.Bool
	acceptAttach atomic.Bool
	acceptSet    atomic.Bool
	starts       atomic.Int64
	ends         atomic.Int64
	attaches     atomic.Int64
	sets         atomic.Int64
	lastOrigin   atomic.Uint64
	rangeData    []heapranges.Range
	mu           sync.Mutex
	// +checklocks:mu
	calls []fakeCall
	// +checklocks:mu
	labels map[unsafe.Pointer]heapranges.Origin
	// +checklocks:mu
	onSet func(unsafe.Pointer, heapranges.Origin)
}

type fakeCall struct {
	clear  bool
	p      unsafe.Pointer
	n      uintptr
	origin heapranges.Origin
	kind   heapranges.Kind
}

// track makes the backend keep the last label of each address, and report it as the range of that address.
func (f *fakeBackend) track(onSet func(unsafe.Pointer, heapranges.Origin)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.labels = make(map[unsafe.Pointer]heapranges.Origin)
	f.onSet = onSet
}

func (f *fakeBackend) label(p unsafe.Pointer) (heapranges.Origin, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	origin, ok := f.labels[p]
	return origin, ok
}

func (f *fakeBackend) recorded() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeCall(nil), f.calls...)
}

func fake() *fakeBackend {
	f := &fakeBackend{}
	f.enabled.Store(true)
	f.acceptStart.Store(true)
	f.acceptAttach.Store(true)
	f.acceptSet.Store(true)
	return f
}

func (f *fakeBackend) backend() rangeBackend {
	return rangeBackend{
		enabled: f.enabled.Load,
		start:   func(_ uint32, _ uint64) bool { f.starts.Add(1); return f.enabled.Load() && f.acceptStart.Load() },
		end:     func(_ uint32, _ uint64) bool { f.ends.Add(1); return true },
		attach:  func(_ uint32, _ uint64) bool { f.attaches.Add(1); return f.enabled.Load() && f.acceptAttach.Load() },
		set: func(p unsafe.Pointer, n uintptr, origin heapranges.Origin, kind heapranges.Kind) heapranges.SetResult {
			f.sets.Add(1)
			f.lastOrigin.Store(uint64(origin))
			if !f.enabled.Load() || !f.acceptSet.Load() {
				return heapranges.SetNothing
			}
			f.mu.Lock()
			f.calls = append(f.calls, fakeCall{p: p, n: n, origin: origin, kind: kind})
			if f.labels != nil {
				f.labels[p] = origin
			}
			onSet := f.onSet
			f.mu.Unlock()
			if onSet != nil {
				onSet(p, origin)
			}
			return heapranges.SetComplete
		},
		clear: func(p unsafe.Pointer, n uintptr) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.calls = append(f.calls, fakeCall{clear: true, p: p, n: n})
		},
		mayHaveTaint: func(p unsafe.Pointer, _ uintptr) bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			_, labelled := f.labels[p]
			return labelled || len(f.rangeData) != 0
		},
		ranges: func(p unsafe.Pointer, n uintptr, buf []heapranges.Range) []heapranges.Range {
			f.mu.Lock()
			defer f.mu.Unlock()
			if origin, labelled := f.labels[p]; labelled && f.rangeData == nil {
				return append(buf, heapranges.Range{Len: uint32(n), Origin: origin}) //nolint:gosec // Test lengths are small.
			}
			return append(buf, f.rangeData...)
		},
	}
}

func clearTestHooks(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { knobs.StartStep = nil; knobs.BeforeCAS = nil; knobs.SlotRead = nil })
}

func TestConcurrentFirstOwnerTableAllocation(t *testing.T) {
	previous := globalTable.Swap(nil)
	capacity := config.MaxConcurrentRequests
	config.MaxConcurrentRequests = 64
	t.Cleanup(func() {
		knobs.BeforeTableAllocation = nil
		globalTable.Store(previous)
		config.MaxConcurrentRequests = capacity
	})
	entered, release := make(chan struct{}), make(chan struct{})
	var allocations atomic.Int64
	knobs.BeforeTableAllocation = func() {
		allocations.Add(1)
		close(entered)
		<-release
	}
	first := make(chan *table, 1)
	go func() { first <- ownerTable() }()
	<-entered
	var wait sync.WaitGroup
	for range 64 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if ownerTable() != nil {
				t.Error("competing request did not skip allocation")
			}
		}()
	}
	wait.Wait()
	close(release)
	table := <-first
	if table == nil || allocations.Load() != 1 || ownerTable() != table {
		t.Fatal("first request did not publish exactly one table")
	}
}

func TestSlotProtocolWithFakeBackend(t *testing.T) {
	f := fake()
	if t0 := newTable(0, f.backend()); t0 != nil || t0.start(1) != heapranges.NoOwner {
		t.Fatal("zero capacity has a table or owner")
	}
	table := newTable(1, f.backend())
	if table.start(0) != heapranges.NoOwner || table.busy.Load() != 0 || f.starts.Load() != 0 {
		t.Fatal("zero span ID claimed a slot")
	}
	f.acceptStart.Store(false)
	if table.start(1) != heapranges.NoOwner || table.busy.Load() != 0 || table.slots[0].state.Load() != 2 {
		t.Fatal("refused start did not release the slot")
	}
	f.acceptStart.Store(true)
	f.acceptAttach.Store(false)
	old := table.start(2)
	if old != heapranges.OwnerOf(0, 2) || table.busy.Load() != 1 || f.attaches.Load() != 1 {
		t.Fatal("owner did not start without a snapshot area")
	}
	if table.pin(old) == nil {
		t.Fatal("cannot pin the live owner")
	}
	table.finish(2)
	if table.start(3) != heapranges.NoOwner || f.ends.Load() != 0 {
		t.Fatal("a pinned slot was reused")
	}
	table.unpin(old)
	if f.ends.Load() != 1 || table.busy.Load() != 0 {
		t.Fatal("last unpin did not clean the slot")
	}
	next := table.start(4)
	if next != heapranges.OwnerOf(0, 3) || table.pin(old) != nil {
		t.Fatal("stale owner reached a new generation")
	}
	table.close(old)
	if table.pin(next) == nil {
		t.Fatal("stale close affected the new owner")
	}
	table.unpin(next)
	table.finish(4)
}

func TestBusyCountCoversStartingSlots(t *testing.T) {
	clearTestHooks(t)
	for pause := 1; pause <= 6; pause++ {
		t.Run(strconv.Itoa(pause), func(t *testing.T) {
			f := fake()
			table := newTable(1, f.backend())
			reached, release, done := make(chan struct{}), make(chan struct{}), make(chan heapranges.Owner, 1)
			knobs.StartStep = func(step int) {
				if step == pause {
					close(reached)
					<-release
				}
			}
			go func() { done <- table.start(42) }()
			<-reached
			state := table.slots[0].state.Load()
			if table.busy.Load() < 1 || (pause >= 2 && state & ^generationMask == 0) {
				t.Error("busy count does not cover a starting slot")
			}
			close(release)
			owner := <-done
			knobs.StartStep = nil
			if owner == heapranges.NoOwner {
				t.Fatal("start failed")
			}
			table.finish(42)
			if table.busy.Load() != 0 {
				t.Fatal("owner was not cleaned")
			}
		})
	}
}

func TestFinishDuringStartRollsBack(t *testing.T) {
	clearTestHooks(t)
	for pause := 2; pause <= 6; pause++ {
		t.Run(strconv.Itoa(pause), func(t *testing.T) {
			f := fake()
			table := newTable(1, f.backend())
			reached, release, done := make(chan struct{}), make(chan struct{}), make(chan heapranges.Owner, 1)
			knobs.StartStep = func(step int) {
				if step == pause {
					close(reached)
					<-release
				}
			}
			go func() { done <- table.start(42) }()
			<-reached
			table.finish(0)
			table.finish(42)
			close(release)
			owner := <-done
			knobs.StartStep = nil
			if pause == 2 {
				if owner == heapranges.NoOwner || table.busy.Load() != 1 {
					t.Fatal("finish before ID affected the start")
				}
				table.finish(42)
			} else if pause < 6 && owner != heapranges.NoOwner {
				t.Fatal("finish during start published an owner")
			}
			if table.busy.Load() != 0 || table.slots[0].state.Load() != 2 || f.ends.Load() != 1 {
				t.Fatalf("cleanup: busy %d state %d end %d", table.busy.Load(), table.slots[0].state.Load(), f.ends.Load())
			}
		})
	}
}

func TestFinishAndUnpinNeverDrop(t *testing.T) {
	clearTestHooks(t)
	f := fake()
	table := newTable(1, f.backend())
	owner := table.start(42)
	if table.pin(owner) == nil {
		t.Fatal("pin failed")
	}
	var forced atomic.Int32
	knobs.BeforeCAS = func(op string) {
		if op == "finish" && forced.Add(1) <= 20 {
			table.slots[0].state.Add(pinUnit)
		}
	}
	table.finish(42)
	knobs.BeforeCAS = nil
	if forced.Load() < 21 || table.slots[0].state.Load()&closingBit == 0 {
		t.Fatal("finish gave up")
	}
	for i := 0; i < 21; i++ {
		table.unpin(owner)
	}
	if f.ends.Load() != 1 || table.busy.Load() != 0 {
		t.Fatal("pins did not drain")
	}

	owner = table.start(43)
	if table.pin(owner) == nil {
		t.Fatal("pin failed")
	}
	forced.Store(0)
	knobs.BeforeCAS = func(op string) {
		if op == "unpin" && forced.Add(1) <= 20 {
			table.slots[0].state.Add(pinUnit)
		}
	}
	var workers sync.WaitGroup
	for i := 0; i < 8; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for j := 0; j < 200; j++ {
				if table.pin(owner) != nil {
					table.unpin(owner)
				}
			}
		}()
	}
	workers.Wait()
	knobs.BeforeCAS = nil
	if forced.Load() < 21 {
		t.Fatal("unpin did not retry")
	}
	table.finish(43)
	for i := 0; i < 21; i++ {
		table.unpin(owner)
	}
	if f.ends.Load() != 2 || table.busy.Load() != 0 {
		t.Fatal("contended unpins did not clean the owner")
	}
}

func TestOwnerWorkIsBounded(t *testing.T) {
	clearTestHooks(t)
	f := fake()
	table := newTable(4, f.backend())
	var calls int
	knobs.BeforeCAS = func(op string) {
		if op == "start" {
			table.slots[calls].state.Add(1)
			calls++
		}
	}
	busy := telemetry.TaintDropped[telemetry.OwnerBusy].Load()
	full := telemetry.TaintDropped[telemetry.OwnerTableFull].Load()
	if table.start(1) != heapranges.NoOwner || calls != 4 || table.busy.Load() != 0 {
		t.Fatal("start did not stop after four failed comparisons")
	}
	if telemetry.TaintDropped[telemetry.OwnerBusy].Load() != busy+1 || telemetry.TaintDropped[telemetry.OwnerTableFull].Load() != full {
		t.Fatal("contention was not counted as busy")
	}
	knobs.BeforeCAS = nil
	owner := table.start(2)
	calls = 0
	index, _ := ownerParts(owner)
	knobs.BeforeCAS = func(op string) {
		if op == "pin" {
			table.slots[index].state.Add(pinUnit)
			calls++
		}
	}
	if table.pin(owner) != nil || calls != 4 {
		t.Fatal("pin did not stop after four failed comparisons")
	}
	knobs.BeforeCAS = nil
	for i := 0; i < 4; i++ {
		table.unpin(owner)
	}
	table.finish(2)
}

func TestNoAccessToAnotherOwner(t *testing.T) {
	f := fake()
	table := newTable(2, f.backend())
	a, b := table.start(1), table.start(2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			if table.pin(a) != nil {
				table.unpin(a)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			if table.pin(b) != nil {
				table.unpin(b)
			}
		}
	}()
	wg.Wait()
	table.finish(1)
	if table.pin(a) != nil || table.pin(b) == nil {
		t.Fatal("owners are not isolated")
	}
	table.unpin(b)
	table.finish(2)
}

func TestCleanGivesTaintedCountToTelemetry(t *testing.T) {
	requestTainted, executedTainted := telemetry.RequestTainted.Swap(0), telemetry.ExecutedTainted.Swap(0)
	t.Cleanup(func() {
		telemetry.RequestTainted.Store(requestTainted)
		telemetry.ExecutedTainted.Store(executedTainted)
	})
	for _, count := range []uint64{5, 0} {
		t.Run(strconv.FormatUint(count, 10), func(t *testing.T) {
			telemetry.RequestTainted.Store(0)
			telemetry.ExecutedTainted.Store(0)
			f := fake()
			backend := f.backend()
			var takes, endsAtTake []int64
			backend.tainted = func(slot uint32) uint64 {
				takes = append(takes, int64(slot))
				endsAtTake = append(endsAtTake, f.ends.Load())
				return count
			}
			table := newTable(1, backend)
			owner := table.start(1)
			if owner == heapranges.NoOwner {
				t.Fatal("cannot start the owner")
			}
			if len(takes) != 0 {
				t.Fatal("the count was taken before the owner ended")
			}
			table.finish(1)
			table.close(owner)
			table.finish(1)
			if len(takes) != 1 || takes[0] != 0 {
				t.Fatalf("the count was taken for the slots %v, want 1 time for the slot 0", takes)
			}
			if endsAtTake[0] != 1 {
				t.Errorf("the owner was ended %d times before the count was taken, want 1", endsAtTake[0])
			}
			if got := telemetry.RequestTainted.Load(); got != count {
				t.Errorf("RequestTainted = %d, want %d", got, count)
			}
			if got := telemetry.ExecutedTainted.Load(); got != count {
				t.Errorf("ExecutedTainted = %d, want %d", got, count)
			}
		})
	}
}
