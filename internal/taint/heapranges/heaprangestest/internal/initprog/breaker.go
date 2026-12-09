// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"fmt"
	"runtime"
	"time"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func analysisPanic() {
	defer heapranges.Recover("analysis panic")
	panic("analysis")
}

func applicationPanic() (recovered bool) {
	defer func() { recovered = recover() == "application" }()
	panic("application")
}

func exerciseBreaker(mode string) string {
	if knobs.Gate == nil || knobs.SetGate == nil || !heapranges.Enabled() {
		return "gate or test hooks unavailable"
	}
	switch mode {
	case "armed":
		knobs.SetGate(0)
		heapranges.Trip("armed")
	case "live":
		heapranges.Trip("live")
	case "recover":
		analysisPanic()
		if !applicationPanic() {
			return "application panic was swallowed"
		}
	case "off":
		knobs.SetGate(2)
		heapranges.Trip("off")
		if knobs.Gate() != 2 || telemetry.HeapTaintTrips.Load() != 0 {
			return fmt.Sprintf("off: gate=%d trips=%d", knobs.Gate(), telemetry.HeapTaintTrips.Load())
		}
		return ""
	case "invariant":
		if knobs.CloneSpanTable == nil || knobs.PoisonEntry == nil {
			return "invariant hooks unavailable"
		}
		// The second object has a size class that no self-test labels at start, so its span has no table yet.
		first, second := new([256]byte), new([4096]byte)
		if !heapranges.Set(addr(first), 256, 1, heapranges.Immutable) || !knobs.CloneSpanTable(addr(second), addr(first)) {
			return "could not prepare mismatched span table"
		}
		_, _, ok := knobs.PoisonEntry(addr(second))
		runtime.KeepAlive(first)
		runtime.KeepAlive(second)
		if ok {
			return "mismatched span table accepted"
		}
		deadline := time.Now().Add(2 * time.Second)
		for telemetry.HeapTaintTrips.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
	default:
		return "unknown mode"
	}
	if knobs.Gate() != 3 || heapranges.Enabled() || telemetry.HeapTaintTrips.Load() != 1 {
		return fmt.Sprintf("first trip: gate=%d enabled=%v trips=%d", knobs.Gate(), heapranges.Enabled(), telemetry.HeapTaintTrips.Load())
	}
	heapranges.Trip("again")
	value := new([64]byte)
	set := heapranges.Set(addr(value), 64, 1, heapranges.Immutable)
	if knobs.Gate() != 3 || telemetry.HeapTaintTrips.Load() != 1 || set {
		return fmt.Sprintf("second trip: gate=%d trips=%d set=%v", knobs.Gate(), telemetry.HeapTaintTrips.Load(), set)
	}
	return ""
}
