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

func exercisePausedWriter() bool {
	if knobs.PausePublish == nil || knobs.PublishPaused == nil || !heapranges.StartOwner(3, 5) {
		return false
	}
	value, other := new([65536]byte), new([65536]byte)
	defer runtime.KeepAlive(value)
	defer runtime.KeepAlive(other)
	p, q := addr(&value[0]), addr(&other[0])
	origin := setOrigin(3, 5, 1)
	if !heapranges.Set(p, 1, origin, heapranges.Immutable) {
		return false
	}
	old := knobs.ReadEntry(p)
	knobs.PausePublish(1)
	defer knobs.PausePublish(0)
	done := make(chan bool, 1)
	go func() {
		done <- heapranges.Set(unsafe.Add(p, 8), 1, origin, heapranges.Immutable)
		runtime.KeepAlive(other)
	}()
	if !waitFor(knobs.PublishPaused) || !heapranges.Set(unsafe.Add(p, 16), 1, origin, heapranges.Immutable) {
		return false
	}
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
	knobs.PausePublish(0)
	select {
	case ok := <-done:
		if !ok {
			return false
		}
	case <-time.After(2 * time.Second):
		return false
	}
	if knobs.PauseTimeout() {
		return false
	}
	knobs.ReclaimRound()
	seen := make(map[uint32]bool)
	for {
		entry := knobs.PopRecord()
		if entry == 0 {
			break
		}
		if seen[entry] {
			return false
		}
		seen[entry] = true
	}
	return seen[old] && len(seen) >= 301
}

func exerciseTwoWritersPoison() bool {
	if knobs.PausePublish == nil || knobs.PublishPaused == nil || knobs.CopyFailures == nil || !heapranges.StartOwner(3, 5) {
		return false
	}
	value, source := new([65536]byte), new([65536]byte)
	defer runtime.KeepAlive(value)
	defer runtime.KeepAlive(source)
	p, q := addr(&value[0]), addr(&source[0])
	origin := setOrigin(3, 5, 1)
	if !heapranges.Set(p, 1, origin, heapranges.Immutable) || !heapranges.Set(q, 1, origin, heapranges.Immutable) {
		return false
	}
	old := knobs.ReadEntry(p)
	knobs.CopyFailures(4)
	defer knobs.CopyFailures(0)
	knobs.PausePublish(1)
	defer knobs.PausePublish(0)
	done := make(chan bool, 1)
	go func() { done <- heapranges.Copy(unsafe.Add(p, 8), q, 1, heapranges.Immutable, heapranges.NoOwner) }()
	if !waitFor(knobs.PublishPaused) || !heapranges.Set(unsafe.Add(p, 16), 1, origin, heapranges.Immutable) {
		return false
	}
	middle := knobs.ReadEntry(p)
	if old == 0 || middle == 0 || old == middle {
		return false
	}
	knobs.PausePublish(0)
	select {
	case ok := <-done:
		if ok {
			return false
		}
	case <-time.After(2 * time.Second):
		return false
	}
	if knobs.PauseTimeout() || knobs.ReadEntry(p) != ^uint32(0) {
		return false
	}
	counts := make(map[uint32]int)
	for processor := uint32(0); processor < 2; processor++ {
		_, _, _, producer, lost := knobs.Retirement(processor, 0)
		if lost != 0 {
			return false
		}
		for pos := uint32(0); pos < producer; pos++ {
			entry, kind, _, _, _ := knobs.Retirement(processor, pos)
			if kind != 1 || entry == 0 {
				return false
			}
			counts[entry]++
		}
	}
	if len(counts) != 6 || counts[old] != 1 || counts[middle] != 1 {
		return false
	}
	for _, count := range counts {
		if count != 1 {
			return false
		}
	}
	knobs.ReclaimRound()
	seen := make(map[uint32]bool)
	for {
		entry := knobs.PopRecord()
		if entry == 0 {
			break
		}
		if seen[entry] || counts[entry] != 1 {
			return false
		}
		seen[entry] = true
	}
	return len(seen) == len(counts) && seen[old] && seen[middle]
}

func exerciseTwoWriters() bool {
	if knobs.PausePublish == nil || knobs.PublishPaused == nil || !heapranges.StartOwner(3, 5) {
		return false
	}
	value := new([65536]byte)
	defer runtime.KeepAlive(value)
	p := addr(&value[0])
	origin := setOrigin(3, 5, 1)
	if !heapranges.Set(p, 1, origin, heapranges.Immutable) {
		return false
	}
	old := knobs.ReadEntry(p)
	knobs.PausePublish(1)
	defer knobs.PausePublish(0)
	done := make(chan bool, 1)
	go func() { done <- heapranges.Set(unsafe.Add(p, 8), 1, origin, heapranges.Immutable) }()
	if !waitFor(knobs.PublishPaused) || !heapranges.Set(unsafe.Add(p, 16), 1, origin, heapranges.Immutable) {
		return false
	}
	middle := knobs.ReadEntry(p)
	if old == 0 || middle == 0 || middle == old {
		return false
	}
	knobs.ReclaimRound()
	if knobs.PopRecord() != 0 {
		return false
	}
	knobs.PausePublish(0)
	select {
	case ok := <-done:
		if !ok {
			return false
		}
	case <-time.After(2 * time.Second):
		return false
	}
	if knobs.PauseTimeout() {
		return false
	}
	var buf [heapranges.MaxRanges]heapranges.Range
	ranges := heapranges.Ranges(p, 17, buf[:0])
	if len(ranges) != 3 {
		return false
	}
	for i, offset := range []uint32{0, 8, 16} {
		if ranges[i].Off != offset || ranges[i].Len != 1 || ranges[i].Origin != origin {
			return false
		}
	}
	counts := make(map[uint32]int)
	for processor := uint32(0); processor < 2; processor++ {
		_, _, _, producer, lost := knobs.Retirement(processor, 0)
		if lost != 0 {
			return false
		}
		for pos := uint32(0); pos < producer; pos++ {
			entry, kind, _, _, _ := knobs.Retirement(processor, pos)
			if kind == 1 {
				counts[entry]++
			}
		}
	}
	if counts[old] != 1 || counts[middle] != 1 {
		return false
	}
	for _, count := range counts {
		if count != 1 {
			return false
		}
	}
	knobs.ReclaimRound()
	seen := make(map[uint32]bool)
	for {
		entry := knobs.PopRecord()
		if entry == 0 {
			break
		}
		if seen[entry] || counts[entry] != 1 {
			return false
		}
		seen[entry] = true
	}
	return seen[old] && seen[middle] && len(seen) == len(counts)
}
