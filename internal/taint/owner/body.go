// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"unicode/utf8"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner/internal/knobs"
)

const noBodyRecord = ^uint16(0)

// labelBody finds the owner from the registered body, never from the goroutine: another goroutine can read the
// body. The slot of the goroutine owner is only tried first, because it is the usual match.
func (t *table) labelBody(receiver, p unsafe.Pointer, n uintptr) {
	t.labelBodyKind(receiver, p, n, heapranges.Recorded)
}

// labelBodyKind is labelBody with the kind of the label: Recorded, or Private for a destination that only
// instrumented code can write.
func (t *table) labelBodyKind(receiver, p unsafe.Pointer, n uintptr, kind heapranges.Kind) {
	first := -1
	if t.backend.goroutineOwner != nil {
		if owner := t.backend.goroutineOwner(); owner != heapranges.NoOwner {
			if index, _ := ownerParts(owner); int(index) < len(t.slots) {
				first = int(index)
				if t.labelBodyInSlot(first, receiver, p, n, kind) {
					return
				}
			}
		}
	}
	for i := range t.slots {
		if i != first && t.labelBodyInSlot(i, receiver, p, n, kind) {
			return
		}
	}
}

// labelBodyInSlot reports whether the slot has the receiver as its registered body, so that the scan stops.
func (t *table) labelBodyInSlot(index int, receiver, p unsafe.Pointer, n uintptr, kind heapranges.Kind) bool {
	s := &t.slots[index]
	state := s.state.Load()
	if state&(transitionBit|liveBit|closingBit) != liveBit || s.bodyAddr.Load() != uintptr(receiver) {
		return false
	}
	owner := heapranges.OwnerOf(uint32(index), state&generationMask) //nolint:gosec // The index is a slot index.
	if t.pin(owner) == nil {
		return false
	}
	defer t.unpin(owner)
	// The count is made before the lock: a busy slot or a full record table must not lose it.
	if !s.bodyCounted.Load() && s.bodyCounted.CompareAndSwap(false, true) {
		telemetry.ExecutedSource.Add(constants.OriginHttpRequestBody)
	}
	if !s.mu.TryLock() {
		telemetry.TaintDropped[telemetry.OwnerBusy].Add(1)
		return true
	}
	defer s.mu.Unlock() // +checklocksignore — TryLock is not modeled by checklocks.

	return t.labelBodyLocked(s, owner, receiver, p, n, kind) // +checklocksforce
}

// +checklocks:s.mu
func (t *table) labelBodyLocked(s *slot, owner heapranges.Owner, receiver, p unsafe.Pointer, n uintptr, kind heapranges.Kind) bool {
	if s.bodyAddr.Load() != uintptr(receiver) || s.bodyWeak.Value() != (*byte)(receiver) {
		return false
	}
	if f := knobs.BodyLabelStep; f != nil {
		f()
	}
	// The read wrote new bytes: a label from before the read describes bytes that are gone.
	t.backend.clear(p, n)
	switch t.backend.set(p, n, s.bodyLabel(owner, p, n), kind) {
	case heapranges.SetNothing:
		telemetry.TaintDropped[telemetry.TaintSetRefused].Add(1)
	case heapranges.SetPartial:
		telemetry.TaintDropped[telemetry.TaintSetPartial].Add(1)
	case heapranges.SetComplete:
	}
	return true
}

// bodyLabel keeps the first bytes of the body for the report, and returns the label of the body record.
// The record keeps raw bytes, because a character can be split between two reads; the report cuts them.
//
// +checklocks:s.mu
func (s *slot) bodyLabel(owner heapranges.Owner, p unsafe.Pointer, n uintptr) heapranges.Origin {
	if s.bodyRecord == 0 {
		if int(s.recordCount) == len(s.records) {
			s.bodyRecord = noBodyRecord
			telemetry.TaintDropped[telemetry.RegistryFull].Add(1)
			return 0
		}
		// A character has at most 4 bytes.
		reserve := min(4*config.TruncationMaxValue, uint64(len(s.arena))-uint64(s.arenaUsed))
		start := s.arenaUsed
		s.bodyLimit = start + uint32(reserve)
		s.records[s.recordCount] = sourceRecord{origin: constants.OriginHttpRequestBody, nameStart: start, nameEnd: start, valueStart: start, valueEnd: start}
		s.recordCount++
		s.bodyRecord = s.recordCount
		s.arenaUsed = s.bodyLimit
	}
	if s.bodyRecord == noBodyRecord {
		return 0
	}
	index := s.bodyRecord - 1
	r := &s.records[index]
	kept := min(n, uintptr(s.bodyLimit-r.valueEnd))
	copy(s.arena[r.valueEnd:s.bodyLimit], unsafe.Slice((*byte)(p), kept)) //nolint:gosec // The read wrote at least n bytes at p.
	r.valueEnd += uint32(kept)                                            //nolint:gosec // The kept bytes fit in the reservation.
	s.bodyRead += uint64(n)
	return heapranges.Origin(uint64(owner) | uint64(index)<<46)
}

// +checklocks:s.mu
func (s *slot) bodySource(r sourceRecord) model.Source {
	value := string(s.arena[r.valueStart:r.valueEnd])
	cut := s.bodyRead > uint64(len(value))
	if cut {
		// The kept bytes can end inside a character.
		for i := len(value) - 1; i >= 0 && i >= len(value)-utf8.UTFMax; i-- {
			if utf8.RuneStart(value[i]) {
				if !utf8.FullRuneInString(value[i:]) {
					value = value[:i]
				}
				break
			}
		}
	}
	value, truncated := valuePrefix(value, config.TruncationMaxValue)
	result := model.Source{Origin: r.origin, Value: value}
	if cut || truncated {
		result.Truncated = model.TruncatedSideRight
	}
	return result
}
