// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"sync"
	"sync/atomic"
	"weak"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner/internal/knobs"
)

const (
	generationMask = uint64(1<<40 - 1)
	transitionBit  = uint64(1 << 40)
	liveBit        = uint64(1 << 41)
	closingBit     = uint64(1 << 42)
	pinUnit        = uint64(1 << 43)
	maxPins        = uint64(1<<21 - 1)
)

type slot struct {
	state       atomic.Uint64
	serverSpan  atomic.Pointer[tracer.Span]
	spanID      atomic.Uint64
	mu          sync.Mutex
	recordCount uint16
	arenaUsed   uint32
	records     [256]sourceRecord
	arena       [64 * 1024]byte
	// bodyAddr is the address of the registered request body, for a scan with no lock.
	// A match is confirmed with bodyWeak under mu.
	bodyAddr atomic.Uintptr
	// bodyCounted is true after the first body read of the request added to the executed source metric.
	bodyCounted atomic.Bool
	// +checklocks:mu
	bodyWeak weak.Pointer[byte]
	// bodyRecord is 0 before the first body read, then 1 plus the index of the body record, or noBodyRecord.
	// +checklocks:mu
	bodyRecord uint16
	// +checklocks:mu
	bodyLimit uint32
	// +checklocks:mu
	bodyRead uint64
}

type table struct {
	busy    atomic.Int64
	slots   []slot
	backend rangeBackend
}

var globalTable atomic.Pointer[table]
var allocatingTable atomic.Bool

func newTable(n int, backend rangeBackend) *table {
	if n <= 0 {
		return nil
	}
	if n > heapranges.MaxOwners {
		n = heapranges.MaxOwners
	}
	t := &table{slots: make([]slot, n), backend: backend}
	for i := range t.slots {
		t.slots[i].state.Store(1)
	}
	return t
}

// Start creates an owner for a server span when capacity is available.
func Start(span *tracer.Span, spanID uint64) heapranges.Owner {
	if span == nil || spanID == 0 {
		return heapranges.NoOwner
	}
	return ownerTable().startSpan(span, spanID)
}

func ownerTable() *table {
	if t := globalTable.Load(); t != nil {
		return t
	}
	if config.MaxConcurrentRequests <= 0 || !allocatingTable.CompareAndSwap(false, true) {
		return nil
	}
	defer allocatingTable.Store(false)
	if t := globalTable.Load(); t != nil {
		return t
	}
	if f := knobs.BeforeTableAllocation; f != nil {
		f()
	}
	t := newTable(config.MaxConcurrentRequests, productionBackend)
	globalTable.Store(t)
	return t
}

func pauseStart(span *tracer.Span, step int) {
	if f := knobs.StartStep; f != nil {
		f(step)
	}
	if f := knobs.SpanStartStep; f != nil {
		f(span, step)
	}
}

func compare(s *slot, operation string, old, next uint64) bool {
	if f := knobs.BeforeCAS; f != nil {
		f(operation)
	}
	return s.state.CompareAndSwap(old, next)
}

func (t *table) startSpan(span *tracer.Span, id uint64) heapranges.Owner {
	if t == nil || span == nil || id == 0 {
		return heapranges.NoOwner
	}
	t.busy.Add(1)
	pauseStart(span, 1)
	failures := 0
	for i := range t.slots {
		s := &t.slots[i]
		state := s.state.Load()
		if state & ^generationMask != 0 {
			continue
		}
		if !compare(s, "start", state, state|transitionBit) {
			failures++
			if failures >= 4 {
				t.busy.Add(-1)
				telemetry.TaintDropped[telemetry.OwnerBusy].Add(1)
				return heapranges.NoOwner
			}
			continue
		}
		generation := state & generationMask
		pauseStart(span, 2)
		s.serverSpan.Store(span)
		s.spanID.Store(id)
		pauseStart(span, 3)
		if !t.backend.start(uint32(i), generation) {
			s.spanID.Store(0)
			s.serverSpan.Store(nil)
			s.state.Store(generation + 1)
			t.busy.Add(-1)
			telemetry.TaintDropped[telemetry.OwnerStartRefused].Add(1)
			return heapranges.NoOwner
		}
		pauseStart(span, 4)
		noSnapshot := knobs.NoSnapshot != nil && knobs.NoSnapshot()
		if noSnapshot || !t.backend.attach(uint32(i), generation) {
			telemetry.TaintDropped[telemetry.SnapshotUnavailable].Add(1)
		}
		pauseStart(span, 5)
		if !compare(s, "publish", generation|transitionBit, generation|liveBit) {
			t.backend.end(uint32(i), generation)
			s.spanID.Store(0)
			s.serverSpan.Store(nil)
			s.state.Store(generation + 1)
			t.busy.Add(-1)
			telemetry.TaintDropped[telemetry.OwnerFinishedDuringStart].Add(1)
			return heapranges.NoOwner
		}
		pauseStart(span, 6)
		return heapranges.OwnerOf(uint32(i), generation)
	}
	t.busy.Add(-1)
	telemetry.TaintDropped[telemetry.OwnerTableFull].Add(1)
	return heapranges.NoOwner
}

func ownerParts(owner heapranges.Owner) (uint32, uint64) {
	return uint32(uint64(owner) >> 40), uint64(owner) & generationMask
}

func (t *table) pin(owner heapranges.Owner) *slot {
	s, dropped := t.tryPin(owner)
	if dropped != nil {
		dropped.Add(1)
	}
	return s
}

// tryPin pins the slot of owner. When the owner cannot be used, it returns the
// counter of the reason, and does not add to it: only the caller knows if
// taint was dropped.
func (t *table) tryPin(owner heapranges.Owner) (*slot, *atomic.Uint64) {
	if t == nil || owner == heapranges.NoOwner {
		return nil, nil
	}
	index, generation := ownerParts(owner)
	if int(index) >= len(t.slots) || generation == 0 {
		return nil, &telemetry.TaintDropped[telemetry.OwnerStale]
	}
	s := &t.slots[index]
	for attempt := 0; attempt < 4; attempt++ {
		state := s.state.Load()
		if state&generationMask != generation {
			return nil, &telemetry.TaintDropped[telemetry.OwnerStale]
		}
		if state&(transitionBit|liveBit|closingBit) != liveBit || state>>43 == maxPins {
			return nil, &telemetry.TaintDropped[telemetry.OwnerBusy]
		}
		if compare(s, "pin", state, state+pinUnit) {
			return s, nil
		}
	}
	return nil, &telemetry.TaintDropped[telemetry.OwnerBusy]
}

func (t *table) live(owner heapranges.Owner) bool {
	if s, _ := t.tryPin(owner); s == nil {
		return false
	}
	t.unpin(owner)
	return true
}

func (t *table) finishSpan(span *tracer.Span, id uint64) {
	if t == nil || span == nil || id == 0 {
		return
	}
	for i := range t.slots {
		s := &t.slots[i]
		if f := knobs.SlotRead; f != nil {
			f()
		}
		state := s.state.Load()
		if state & ^generationMask == 0 || state&closingBit != 0 || s.spanID.Load() != id || s.serverSpan.Load() != span {
			continue
		}
		t.closeSlot(uint32(i), state&generationMask, state)
	}
}

func (t *table) close(owner heapranges.Owner) {
	if t == nil || owner == heapranges.NoOwner {
		return
	}
	index, generation := ownerParts(owner)
	if int(index) >= len(t.slots) || generation == 0 {
		return
	}
	t.closeSlot(index, generation, t.slots[index].state.Load())
}

func (t *table) closeSlot(index uint32, generation, state uint64) {
	s := &t.slots[index]
	for state&generationMask == generation && state & ^generationMask != 0 && state&closingBit == 0 {
		next := state | closingBit
		clean := state&(transitionBit|liveBit) == liveBit && state>>43 == 0
		if clean {
			next = generation | transitionBit | closingBit
		}
		if compare(s, "finish", state, next) {
			if clean {
				t.clean(index, generation)
			}
			return
		}
		state = s.state.Load()
	}
}

func (t *table) unpin(owner heapranges.Owner) {
	index, generation := ownerParts(owner)
	s := &t.slots[index]
	for {
		state := s.state.Load()
		if state&generationMask != generation || state&(transitionBit|liveBit) != liveBit || state>>43 == 0 {
			return
		}
		clean := state&closingBit != 0 && state>>43 == 1
		next := state - pinUnit
		if clean {
			next = generation | transitionBit | closingBit
		}
		if compare(s, "unpin", state, next) {
			if clean {
				t.clean(index, generation)
			}
			return
		}
	}
}

// clean runs with the transition bit and no pin, so no other goroutine holds or takes the slot lock.
//
// +checklocksignore
func (t *table) clean(index uint32, generation uint64) {
	s := &t.slots[index]
	t.backend.end(index, generation)
	// The end of the owner stops new writes at the check that the owner is live. A write that already
	// passed this check can still add 1 after the take: the start of the next owner sets the count to 0.
	if t.backend.tainted != nil {
		if count := t.backend.tainted(index); count != 0 {
			telemetry.RequestTainted.Add(count)
		}
	}
	if t.backend.goroutineOwner != nil && t.backend.setOwner != nil && t.backend.goroutineOwner() == heapranges.OwnerOf(index, generation) {
		t.backend.setOwner(heapranges.NoOwner)
	}
	s.recordCount = 0
	s.arenaUsed = 0
	clear(s.records[:])
	clear(s.arena[:])
	s.bodyAddr.Store(0)
	s.bodyCounted.Store(false)
	s.bodyWeak = weak.Pointer[byte]{}
	s.bodyRecord, s.bodyLimit, s.bodyRead = 0, 0, 0
	s.spanID.Store(0)
	s.serverSpan.Store(nil)
	s.state.Store(generation + 1)
	t.busy.Add(-1)
}
