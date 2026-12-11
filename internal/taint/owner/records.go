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

type sourceRecord struct {
	origin               constants.Origin
	nameStart, nameEnd   uint32
	valueStart, valueEnd uint32
	truncated            bool
}

func namePrefix(name string) string {
	if len(name) <= 256 {
		return name
	}
	n := 256
	for n > 0 && !utf8.RuneStart(name[n]) {
		n--
	}
	return name[:n]
}

func valuePrefix(value string, max uint64) (string, bool) {
	if uint64(len(value)) <= max {
		return value, false
	}
	var count uint64
	for index := range value {
		if count == max {
			return value[:index], true
		}
		count++
	}
	return value, false
}

func (t *table) addSource(owner heapranges.Owner, p unsafe.Pointer, n uintptr, kind heapranges.Kind, origin constants.Origin, name string, value string) bool {
	if n < 2 || n > 64*1024 || p == nil {
		return false
	}
	if f := knobs.BeforePin; f != nil {
		f()
	}
	s := t.pin(owner)
	if s == nil {
		return false
	}
	defer t.unpin(owner)
	if f := knobs.AfterPin; f != nil {
		f()
	}
	if !s.mu.TryLock() {
		telemetry.TaintDropped[telemetry.OwnerBusy].Add(1)
		return false
	}
	defer s.mu.Unlock() // +checklocksignore — TryLock is not modeled by checklocks.
	return t.addSourceLocked(s, owner, p, n, kind, origin, name, value)
}

// sensitiveOrigin is the bit of an origin that keeps the bytes of a sensitive source redacted, also after a
// transform gives them the origin of another source.
const sensitiveOrigin heapranges.Origin = 1 << 54

// sensitiveSource reports whether a redaction pattern matches the name or the value of a source. It reads the
// copies in the arena of the owner: a pattern match on the strings of the caller would make them escape, and
// the hooks give them with a promise that they do not.
func sensitiveSource(name, value []byte) bool {
	return (config.RedactionNamePattern != nil && config.RedactionNamePattern.Match(name)) ||
		(config.RedactionValuePattern != nil && config.RedactionValuePattern.Match(value))
}

// addSourceLocked makes a record and labels the memory, for a caller that pinned the owner and holds the slot lock.
func (t *table) addSourceLocked(s *slot, owner heapranges.Owner, p unsafe.Pointer, n uintptr, kind heapranges.Kind, origin constants.Origin, name string, value string) bool {
	name = namePrefix(name)
	value, truncated := valuePrefix(value, config.TruncationMaxValue)
	needed := len(name) + len(value)
	if int(s.recordCount) == len(s.records) || needed > len(s.arena)-int(s.arenaUsed) {
		telemetry.TaintDropped[telemetry.RegistryFull].Add(1)
		return t.backend.set(p, n, 0, kind) == heapranges.SetComplete
	}
	start := s.arenaUsed
	nameEnd := start + uint32(len(name))     //nolint:gosec // Both lengths fit in the arena.
	valueEnd := nameEnd + uint32(len(value)) //nolint:gosec // Both lengths fit in the arena.
	copy(s.arena[start:nameEnd], name)
	copy(s.arena[nameEnd:valueEnd], value)
	index := s.recordCount
	label := heapranges.Origin(uint64(owner) | uint64(index)<<46)
	if sensitiveSource(s.arena[start:nameEnd], s.arena[nameEnd:valueEnd]) {
		label |= sensitiveOrigin
	}
	result := t.backend.set(p, n, label, kind)
	if result == heapranges.SetNothing {
		clear(s.arena[start:valueEnd])
		telemetry.TaintDropped[telemetry.TaintSetRefused].Add(1)
		return false
	}
	if result == heapranges.SetPartial {
		telemetry.TaintDropped[telemetry.TaintSetPartial].Add(1)
	}
	s.records[index] = sourceRecord{origin: origin, nameStart: start, nameEnd: nameEnd, valueStart: nameEnd, valueEnd: valueEnd, truncated: truncated}
	s.recordCount++
	s.arenaUsed = valueEnd
	telemetry.ExecutedSource.Add(origin)
	return result == heapranges.SetComplete
}

// source runs with the slot lock, which its callers take with TryLock.
//
// +checklocksignore
func (s *slot) source(index uint8) (model.Source, bool) {
	if uint16(index) >= s.recordCount {
		return model.Source{}, false
	}
	r := s.records[index]
	if uint16(index)+1 == s.bodyRecord {
		return s.bodySource(r), true
	}
	result := model.Source{Origin: r.origin, Name: string(s.arena[r.nameStart:r.nameEnd]), Value: string(s.arena[r.valueStart:r.valueEnd])}
	if r.truncated {
		result.Truncated = model.TruncatedSideRight
	}
	return result, true
}

func init() { knobs.Usage = usage }

func usage() (records, arena int) {
	t := globalTable.Load()
	if t == nil {
		return 0, 0
	}
	for i := range t.slots {
		s := &t.slots[i]
		s.mu.Lock()
		records, arena = max(records, int(s.recordCount)), max(arena, int(s.arenaUsed))
		s.mu.Unlock()
	}
	return records, arena
}
