// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"fmt"
	"math"
	"runtime"
	"runtime/debug"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func reservedQueuesClean() bool {
	for processor := uint32(0); processor < 2; processor++ {
		_, _, _, producer, _ := knobs.Retirement(processor, 0)
		for pos := uint32(0); pos < producer; pos++ {
			entry, _, _, _, _ := knobs.Retirement(processor, pos)
			if entry == ^uint32(0) || entry == ^uint32(1) {
				return false
			}
		}
	}
	return true
}

func exerciseReserved(mode string) string {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(1 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	if mode == "private" || mode == "poison" {
		value := new([65536]byte)
		p := unsafe.Pointer(&value[0])
		defer runtime.KeepAlive(value)
		if mode == "private" {
			if !knobs.CompareEntry(p, 0, ^uint32(1)) || heapranges.Any(p, 1) {
				return "private entry is not clean"
			}
			if !heapranges.Set(p, 1, 1, heapranges.Private) {
				return "could not label private object"
			}
			heapranges.Clear(p, 1)
			knobs.RefillOnce()
			runtime.GC()
			if knobs.ReadEntry(p) != ^uint32(1) || heapranges.Any(p, 1) {
				return "private entry was not retained"
			}
		} else {
			if _, _, ok := knobs.PoisonEntry(p); !ok || knobs.ReadEntry(p) != ^uint32(0) || !heapranges.Any(p, 1) {
				return "poison entry is not conservative"
			}
			heapranges.Clear(p, 1)
			if knobs.ReadEntry(p) != ^uint32(0) {
				return "clear removed poison"
			}
		}
		if !reservedQueuesClean() {
			return "reserved entry was queued"
		}
		return ""
	}
	return exerciseExhaustedSpan(mode)
}

func exerciseExhaustedSpan(mode string) string {
	var values [256]*[256]byte
	var first, second *[256]byte
	var span uintptr
	for i := range values {
		values[i] = new([256]byte)
		offset, size, index, ok := knobs.Classify(unsafe.Pointer(values[i]), 1)
		if !ok {
			return "could not classify destination"
		}
		base := uintptr(unsafe.Pointer(values[i])) - offset - uintptr(index)*size
		if i != 0 && base == span {
			first, second = values[i-1], values[i]
			break
		}
		span = base
	}
	if first == nil {
		return "no destination objects shared a span"
	}
	source := new([65536]byte)
	unused := new([512]byte)
	sp, dp := unsafe.Pointer(source), unsafe.Pointer(first)
	if knobs.SpanState(dp) != 0 {
		return "destination span already has a table"
	}
	switch mode {
	case "ordinary":
		if !heapranges.Set(sp, 1, 1, heapranges.Immutable) {
			return "could not label source"
		}
	case "sensitive":
		if !heapranges.Set(sp, 1, heapranges.Origin(1<<54), heapranges.Immutable) {
			return "could not label sensitive source"
		}
	case "unknown":
		if _, _, ok := knobs.PoisonEntry(sp); !ok {
			return "could not poison source"
		}
	default:
		return "unknown mode"
	}
	for knobs.AllocateUnits(1) != 0 {
	}
	if heapranges.Copy(dp, sp, 1, heapranges.Immutable, heapranges.NoOwner) || knobs.SpanState(dp) != 1 ||
		knobs.ReadEntry(unsafe.Pointer(second)) != ^uint32(0) || !heapranges.Any(unsafe.Pointer(second), 1) {
		return fmt.Sprintf("exhausted span not poisoned: state=%d", knobs.SpanState(dp))
	}
	if heapranges.Set(unsafe.Pointer(unused), 1, 1, heapranges.Immutable) || knobs.SpanState(unsafe.Pointer(unused)) != 0 {
		return "failed source label did not remain clean"
	}
	if heapranges.Copy(dp, sp, 1, heapranges.Private, heapranges.NoOwner) || knobs.ReadEntry(dp) != ^uint32(0) || !reservedQueuesClean() {
		return "poisoned span accepted a private buffer or queued a marker"
	}
	runtime.GC()
	if knobs.SpanState(dp) != 1 {
		return "sweep cleared a span with live objects"
	}
	runtime.KeepAlive(values)
	runtime.KeepAlive(source)
	runtime.KeepAlive(unused)
	return ""
}
