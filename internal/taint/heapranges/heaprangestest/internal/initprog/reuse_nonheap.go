// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"math"
	"runtime"
	"runtime/debug"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

var nonHeapStatic [128]byte

//go:noinline
func cleanStackReads() bool {
	var value [128]byte
	p := unsafe.Pointer(&value[0]) //nolint:gosec // The test needs a stack address without changing its lifetime.
	if heapranges.Set(p, 1, 1, heapranges.Immutable) || heapranges.MayHaveTaint(p, 1) || heapranges.Any(p, 1) || len(heapranges.Ranges(p, 1, nil)) != 0 {
		return false
	}
	heapranges.Clear(p, 1)
	inputs := []heapranges.Input{{P: p, N: 1}}
	segments := []heapranges.Segment{{DstLen: 1, SrcLen: 1, Flags: heapranges.SegmentExact}}
	if heapranges.Copy(p, p, 1, heapranges.Immutable, heapranges.NoOwner) ||
		heapranges.Map(p, 1, inputs, segments, heapranges.Immutable, heapranges.NoOwner) {
		return false
	}
	runtime.KeepAlive(value)
	return true
}

func exerciseNonHeap() string {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(4 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	before := knobs.TablesCreated()
	static := unsafe.Pointer(&nonHeapStatic[0]) //nolint:gosec // The test needs the address of a static object.
	if heapranges.Set(static, 1, 1, heapranges.Immutable) || heapranges.MayHaveTaint(static, 1) || heapranges.Any(static, 1) || len(heapranges.Ranges(static, 1, nil)) != 0 {
		return "static memory was tainted"
	}
	if !cleanStackReads() {
		return "stack memory was tainted"
	}
	manual := knobs.ManualSpan()
	if manual == nil {
		return "runtime did not allocate a manual span"
	}
	defer knobs.FreeManualSpan(manual)
	if heapranges.Set(manual, 1, 1, heapranges.Immutable) || heapranges.MayHaveTaint(manual, 1) || heapranges.Any(manual, 1) || len(heapranges.Ranges(manual, 1, nil)) != 0 {
		return "manual span was tainted"
	}
	if knobs.TablesCreated() != before {
		return "non-heap memory allocated a taint table"
	}
	return ""
}
