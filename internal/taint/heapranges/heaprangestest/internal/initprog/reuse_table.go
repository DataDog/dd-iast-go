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

func exerciseReuseTable(mode string) string {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(4 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	if mode == "detached" {
		return exerciseTableSpanReuse()
	}
	value := new([256]byte)
	p := unsafe.Pointer(value)
	record := knobs.MakeRecord(0, 1, 0)
	if record == 0 || !knobs.StaleSpanTable(p, record) {
		return "could not prepare stale table"
	}
	state := knobs.SpanState(p)
	if state == 0 || state&63 != 0 || heapranges.MayHaveTaint(p, 1) || heapranges.Any(p, 1) || len(heapranges.Ranges(p, 1, nil)) != 0 {
		return "reader saw a stale table"
	}
	if heapranges.Set(p, 1, 1, heapranges.Immutable) || heapranges.Any(p, 1) || knobs.Gate() != 1 {
		return "writer used a stale table"
	}
	runtime.GC()
	runtime.GC()
	if knobs.SpanState(p) != state || knobs.ReadEntry(p) != 0 || !heapranges.Set(p, 1, 1, heapranges.Immutable) || !heapranges.Any(p, 1) {
		return "sweep did not reset the stale table"
	}
	runtime.KeepAlive(value)
	return ""
}
