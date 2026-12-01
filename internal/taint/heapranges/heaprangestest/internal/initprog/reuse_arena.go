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

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

var arenaDestination *[65536]byte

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
	p := addr(&value[0])
	before := knobs.TablesCreated()
	if heapranges.Set(p, 1, 1, heapranges.Immutable) || heapranges.MayHaveTaint(p, 1) || heapranges.Any(p, 1) || len(heapranges.Ranges(p, 1, nil)) != 0 {
		return "arena memory was tainted"
	}
	if knobs.TablesCreated() != before {
		return "arena memory allocated a taint table"
	}
	arenaDestination = new([65536]byte)
	dst := arenaDestination
	dp := addr(&dst[0])
	if !heapranges.StartOwner(3, 5) {
		return "destination owner setup failed"
	}
	if !heapranges.Set(dp, 64, setOrigin(3, 5, 1), heapranges.Immutable) {
		return "destination taint setup failed"
	}
	copy(dst[:64], value[:64])
	if !heapranges.Copy(dp, p, 64, heapranges.Immutable, heapranges.NoOwner) || heapranges.Any(dp, 64) {
		return "copy from clean arena retained taint"
	}
	inputs := []heapranges.Input{{P: p, N: 64}}
	segments := []heapranges.Segment{{DstLen: 64, SrcLen: 64, Flags: heapranges.SegmentExact}}
	if !heapranges.Map(dp, 64, inputs, segments, heapranges.Immutable, heapranges.NoOwner) || heapranges.Any(dp, 64) {
		return "map from clean arena added taint"
	}
	runtime.KeepAlive(dst)
	runtime.KeepAlive(value)
	return ""
}
