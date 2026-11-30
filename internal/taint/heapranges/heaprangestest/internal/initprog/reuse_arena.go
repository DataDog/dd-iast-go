// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build goexperiment.arenas

package main

import (
	"arena"
	"math"
	"runtime"
	"runtime/debug"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func exerciseArenaReuse() string {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(4 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	a := arena.NewArena()
	defer a.Free()
	value := arena.MakeSlice[byte](a, 256, 256)
	p := unsafe.Pointer(&value[0])
	before := knobs.TablesCreated()
	if heapranges.Set(p, 1, 1, heapranges.Immutable) || heapranges.MayHaveTaint(p, 1) || heapranges.Any(p, 1) || len(heapranges.Ranges(p, 1, nil)) != 0 {
		return "arena memory was tainted"
	}
	if knobs.TablesCreated() != before {
		return "arena memory allocated a taint table"
	}
	runtime.KeepAlive(value)
	return ""
}
