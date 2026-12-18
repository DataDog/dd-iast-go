// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// coarseOrigin reports whether an accessor that gives the origin to can return bytes that have the origin from.
func coarseOrigin(from, to constants.Origin) bool {
	switch to {
	case constants.OriginHttpRequestParameter:
		return from == constants.OriginHttpRequestQuery || from == constants.OriginHttpRequestBody
	case constants.OriginHttpRequestCookieValue:
		return from == constants.OriginHttpRequestHeader
	case constants.OriginHttpRequestPathParameter:
		return from == constants.OriginHttpRequestPath
	case constants.OriginHttpRequestMultipartParameter:
		return from == constants.OriginHttpRequestBody
	default:
		return false
	}
}

// relabel counts the accessor call in the executed source metric for a live owner, before the checks on the
// value: the count must not depend on the value. A value that cannot have a label adds to no drop counter.
func (t *table) relabel(owner heapranges.Owner, p unsafe.Pointer, n uintptr, to constants.Origin, name string) {
	t.relabelAfter(owner, heapranges.NoOwner, p, n, to, name)
}

// relabelAfter is relabel for a call that an inner accessor already counted if inner is a live owner.
func (t *table) relabelAfter(owner, inner heapranges.Owner, p unsafe.Pointer, n uintptr, to constants.Origin, name string) {
	s, dropped := t.tryPin(owner)
	if s == nil {
		if owner == heapranges.NoOwner {
			dropped = &telemetry.TaintDropped[telemetry.OwnerNotFound]
		}
		if dropped != nil && labelSize(p, n) && t.backend.mayHaveTaint(p, n) {
			dropped.Add(1)
		}
		return
	}
	defer t.unpin(owner)
	// The pin shows that owner is live: only another owner needs its own check.
	if inner == heapranges.NoOwner || (inner != owner && !t.live(inner)) {
		telemetry.ExecutedSource.Add(to)
	}
	// Accessors such as url.Values.Get also run on values that the application built: most calls stop here.
	if !labelSize(p, n) || !t.backend.mayHaveTaint(p, n) {
		return
	}
	// One lock for the check and the new record: two callers cannot both see the coarse origin.
	if !s.mu.TryLock() {
		telemetry.TaintDropped[telemetry.OwnerBusy].Add(1)
		return
	}
	defer s.mu.Unlock() // +checklocksignore — TryLock is not modeled by checklocks.
	var storage [heapranges.MaxRanges]heapranges.Range
	ranges := t.backend.ranges(p, n, storage[:0])
	if len(ranges) == 0 || ranges[0].Origin.Owner() != owner {
		return
	}
	end := uintptr(0)
	for _, r := range ranges {
		if uintptr(r.Off) != end || r.Flags&1 != 0 || r.Origin != ranges[0].Origin {
			return
		}
		end += uintptr(r.Len)
	}
	index := uint16(uint64(ranges[0].Origin) >> 46 & 0xff)
	if end != n || index >= s.recordCount || !coarseOrigin(s.records[index].origin, to) {
		return
	}
	// Only the body gives a value in several reads, and so in several adjacent ranges.
	if len(ranges) > 1 && s.records[index].origin != constants.OriginHttpRequestBody {
		return
	}
	t.addSourceLocked(s, owner, p, n, heapranges.Immutable, to, name, unsafe.String((*byte)(p), n)) //nolint:gosec // The caller gives the n bytes of a live string.
}
