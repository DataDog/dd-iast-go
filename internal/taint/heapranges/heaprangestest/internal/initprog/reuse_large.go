// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"math"
	"runtime"
	"runtime/debug"
	"strconv"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func exerciseLargeReuse() string {
	if strconv.IntSize != 64 {
		return "requires a 64-bit architecture"
	}
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(4 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	n := uint64(1)
	n <<= 32
	value := make([]byte, int(n))
	p := unsafe.Pointer(&value[0])
	if uint64(knobs.HeapSpanSize(p)) < n {
		return "oversized allocation is not a heap object"
	}
	small := new([65536]byte)
	q := unsafe.Pointer(small)
	if !heapranges.Set(q, 1, 1, heapranges.Immutable) {
		return "could not label the control object"
	}
	entry, tables := knobs.ReadEntry(q), knobs.TablesCreated()
	if heapranges.Set(p, 1, 1, heapranges.Immutable) || heapranges.Copy(p, q, 1, heapranges.Immutable, heapranges.NoOwner) ||
		heapranges.Copy(q, p, 1, heapranges.Immutable, heapranges.NoOwner) || heapranges.Any(p, 1) || knobs.ReadEntry(q) != entry || knobs.TablesCreated() != tables {
		return "oversized object was accepted or changed the control object"
	}
	runtime.KeepAlive(value)
	runtime.KeepAlive(small)
	return ""
}
