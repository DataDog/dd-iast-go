// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"runtime"
	"time"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func exercisePausedReader(skipAnnouncement bool) bool {
	if knobs.PauseReader == nil || knobs.ReaderPaused == nil || knobs.SkipReaderAnnouncement == nil || !heapranges.StartOwner(3, 5) {
		return false
	}
	value, other := new([65536]byte), new([65536]byte)
	defer runtime.KeepAlive(value)
	defer runtime.KeepAlive(other)
	p, q := unsafe.Pointer(&value[0]), unsafe.Pointer(&other[0])
	origin := setOrigin(3, 5, 1)
	tail := knobs.MakeRecord(8, 1, 0)
	head := knobs.MakeRecord(0, 1, tail)
	if tail == 0 || head == 0 || !knobs.RecordDetails(tail, uint64(origin), 0, 0, 0, 0) ||
		!knobs.RecordDetails(head, uint64(origin), 0, 0, 0, 0) || !knobs.CompareEntry(p, 0, head) {
		return false
	}
	if skipAnnouncement {
		knobs.SkipReaderAnnouncement(1)
		defer knobs.SkipReaderAnnouncement(0)
	}
	knobs.PauseReader(1)
	defer knobs.PauseReader(0)
	done := make(chan []heapranges.Range, 1)
	go func() {
		var buf [heapranges.MaxRanges]heapranges.Range
		done <- heapranges.Ranges(p, 10, buf[:0])
		runtime.KeepAlive(other)
	}()
	if !waitFor(knobs.ReaderPaused) {
		return false
	}
	heapranges.Clear(p, 10)
	if knobs.ReadEntry(p) != 0 {
		return false
	}
	if skipAnnouncement {
		knobs.ReclaimRound()
		if knobs.PopRecord() != tail || !knobs.RecordDetails(tail, uint64(setOrigin(3, 5, 2)), 0, 0, 0, 0) {
			return false
		}
	} else {
		for i := 0; i < 300; i++ {
			if !heapranges.Set(q, 1, origin, heapranges.Immutable) {
				return false
			}
			heapranges.Clear(q, 1)
			knobs.ReclaimRound()
			if knobs.PopRecord() != 0 || knobs.PauseTimeout() {
				return false
			}
		}
	}
	knobs.PauseReader(0)
	select {
	case ranges := <-done:
		if knobs.PauseTimeout() || len(ranges) != 2 || ranges[0].Off != 0 || ranges[0].Origin != origin || ranges[1].Off != 8 {
			return false
		}
		if skipAnnouncement {
			return ranges[1].Origin == setOrigin(3, 5, 2)
		}
		return ranges[1].Origin == origin
	case <-time.After(2 * time.Second):
		return false
	}
}
