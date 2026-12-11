// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"math"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// Segment describes a range and its source when it belongs to the request.
type Segment struct {
	Range  heapranges.Range
	Source model.Source
	Known  bool
}

func (t *table) isTainted(owner heapranges.Owner, p unsafe.Pointer, n uintptr) bool {
	s := t.pin(owner)
	if s == nil {
		return false
	}
	defer t.unpin(owner)
	var storage [heapranges.MaxRanges]heapranges.Range
	ranges := t.backend.ranges(p, n, storage[:0])
	if !s.mu.TryLock() {
		telemetry.TaintDropped[telemetry.OwnerBusy].Add(1)
		return false
	}
	defer s.mu.Unlock() // +checklocksignore — TryLock is not modeled by checklocks.
	for _, r := range ranges {
		if r.Flags&1 == 0 && r.Origin.Owner() == owner && uint16(uint64(r.Origin)>>46&0xff) < s.recordCount {
			return true
		}
	}
	return false
}

func (t *table) attribute(owner heapranges.Owner, p unsafe.Pointer, n uintptr, buf []Segment) []Segment {
	return t.attributeCached(owner, p, n, buf, nil)
}

func (t *table) attributeCached(owner heapranges.Owner, p unsafe.Pointer, n uintptr, buf []Segment, cache map[heapranges.Origin]model.Source) []Segment {
	buf = buf[:0]
	s := t.pin(owner)
	if s == nil {
		return buf
	}
	defer t.unpin(owner)
	var storage [heapranges.MaxRanges]heapranges.Range
	ranges := t.backend.ranges(p, n, storage[:0])
	if !s.mu.TryLock() {
		telemetry.TaintDropped[telemetry.OwnerBusy].Add(1)
		return buf
	}
	defer s.mu.Unlock() // +checklocksignore — TryLock is not modeled by checklocks.
	limit := config.MaxRangeCount
	if limit == 0 {
		return buf
	}
	for i, r := range ranges {
		if uint64(i+1) == limit && i+1 < len(ranges) {
			end := uint64(ranges[len(ranges)-1].Off) + uint64(ranges[len(ranges)-1].Len)
			if end > uint64(r.Off) {
				length := min(end-uint64(r.Off), math.MaxUint32)
				r.Len = uint32(length)
			}
			buf = append(buf, Segment{Range: r})
			break
		}
		part := Segment{Range: r}
		if r.Flags&1 == 0 && r.Origin.Owner() == owner {
			key := r.Origin & ((1 << 54) - 1)
			part.Source, part.Known = cache[key]
			if !part.Known {
				index := uint8(uint64(r.Origin) >> 46 & 0xff)
				part.Source, part.Known = s.source(index)
				if part.Known && cache != nil {
					cache[key] = part.Source
				}
			}
		}
		buf = append(buf, part)
	}
	return buf
}
