// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"context"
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
	default:
		return false
	}
}

func (t *table) relabelFrom(ctx context.Context, p unsafe.Pointer, n uintptr, to constants.Origin, name string) {
	// Accessors such as url.Values.Get also run on values that the application built: most calls stop here,
	// before the owner lookup calls the Value method of the application's context.
	if !t.backend.mayHaveTaint(p, n) {
		return
	}
	t.relabel(fromContext(ctx), p, n, to, name)
}

func (t *table) relabel(owner heapranges.Owner, p unsafe.Pointer, n uintptr, to constants.Origin, name string) {
	if owner == heapranges.NoOwner {
		telemetry.TaintDropped[telemetry.OwnerNotFound].Add(1)
		return
	}
	s := t.pin(owner)
	if s == nil {
		return
	}
	defer t.unpin(owner)
	// One lock for the check and the new record: two callers cannot both see the coarse origin.
	if !s.mu.TryLock() {
		telemetry.TaintDropped[telemetry.OwnerBusy].Add(1)
		return
	}
	defer s.mu.Unlock() // +checklocksignore — TryLock is not modeled by checklocks.
	var storage [heapranges.MaxRanges]heapranges.Range
	ranges := t.backend.ranges(p, n, storage[:0])
	if len(ranges) != 1 || ranges[0].Off != 0 || uintptr(ranges[0].Len) != n || ranges[0].Flags&1 != 0 || ranges[0].Origin.Owner() != owner {
		return
	}
	index := uint16(uint64(ranges[0].Origin) >> 46 & 0xff)
	if index >= s.recordCount || !coarseOrigin(s.records[index].origin, to) {
		return
	}
	t.addSourceLocked(s, owner, p, n, heapranges.Immutable, to, name, unsafe.String((*byte)(p), n)) //nolint:gosec // The caller gives the n bytes of a live string.
}
