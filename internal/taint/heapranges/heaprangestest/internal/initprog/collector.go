// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"math"
	"runtime"
	"runtime/debug"
)

// stopCollector turns the automatic garbage collection off, waits for the end
// of a cycle that is in progress, and returns the percentage that was set.
//
// debug.SetGCPercent waits only for the mark phase. After it, the collector
// still makes each P flush its caches, and its worker keeps a P during this
// wait. A scenario that pauses a goroutine inside the runtime holds a P that
// cannot be preempted. With 2 Ps, the goroutine that must end the pause then
// has no P, and the pause lasts until its time limit. runtime.ReadMemStats
// needs the world semaphore, which the collector holds to the end of its cycle.
func stopCollector() (previous int) {
	previous = debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return previous
}
