// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"runtime"
	"time"
	"unsafe"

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

func exerciseBreaker(mode string) bool {
	if knobs.Gate == nil || knobs.SetGate == nil || !heapranges.Enabled() {
		return false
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
			return false
		}
	case "off":
		knobs.SetGate(2)
		heapranges.Trip("off")
		return knobs.Gate() == 2 && telemetry.HeapTaintTrips.Load() == 0
	case "invariant":
		if knobs.CloneSpanTable == nil || knobs.PoisonEntry == nil {
			return false
		}
		first, second := new([256]byte), new([2048]byte)
		if !heapranges.Set(unsafe.Pointer(first), 256, 1, heapranges.Immutable) || !knobs.CloneSpanTable(unsafe.Pointer(second), unsafe.Pointer(first)) {
			return false
		}
		_, _, ok := knobs.PoisonEntry(unsafe.Pointer(second))
		runtime.KeepAlive(first)
		runtime.KeepAlive(second)
		if ok {
			return false
		}
		deadline := time.Now().Add(2 * time.Second)
		for telemetry.HeapTaintTrips.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
	default:
		return false
	}
	if knobs.Gate() != 3 || heapranges.Enabled() || telemetry.HeapTaintTrips.Load() != 1 {
		return false
	}
	heapranges.Trip("again")
	value := new([64]byte)
	return knobs.Gate() == 3 && telemetry.HeapTaintTrips.Load() == 1 && !heapranges.Set(unsafe.Pointer(value), 64, 1, heapranges.Immutable)
}
