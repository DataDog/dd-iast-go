// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"runtime"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	_ "github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs" // otelc injects this import after Go resolves dependencies.
)

var (
	settings                 environment
	offReason                string
	runtimeEnabled           func() bool
	runtimeGateCAS           func(uint32, uint32) bool
	runtimePlatformSupported func() bool
	runtimeProbe             func(unsafe.Pointer, uintptr)
	probeFailure             string
	probeObject              *[64]byte
)

// Enabled reports whether heap taint tracking is active.
func Enabled() bool {
	return settings.iastEnabled && settings.trackingEnabled && settings.memoryLimit != 0 && runtimeEnabled != nil && runtimeEnabled()
}

// Armed reports whether heap taint tracking waits for its first use. A hook that runs in this state does no
// range work, but tracking can become active before the hooked call returns.
func Armed() bool {
	return settings.iastEnabled && settings.trackingEnabled && settings.memoryLimit != 0 && runtimeGateState != nil && runtimeGateState() == 0
}

// loweringHookPoints is the number of runtime functions that have a propagation hook.
const loweringHookPoints = 8

func init() {
	settings = readEnvironment()
	if runtimeEnabled != nil {
		// The metric tells what the build has, also when taint tracking is off.
		telemetry.InstrumentedPropagation.Add(loweringHookPoints)
	}
	offReason = initializeGate()
	if offReason != "" && runtimeGateCAS != nil {
		runtimeGateCAS(0, 2)
	}
	reportEnvironment(settings, offReason == "", offReason)
}

func initializeGate() string {
	switch {
	case !settings.iastEnabled:
		return "IAST disabled"
	case !settings.trackingEnabled:
		return "taint tracking disabled"
	case settings.memoryLimit == 0:
		return "memory limit is zero"
	case runtimeEnabled == nil || runtimeGateCAS == nil || runtimePlatformSupported == nil || runtimeProbe == nil:
		return "not woven"
	case (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") || !runtimePlatformSupported():
		return "unsupported platform"
	}
	worker, ok := newSlabWorker(settings.memoryLimit)
	if !ok {
		return "slab initialization failed"
	}
	if reason := runProbe(); reason != "" {
		telemetry.HeapTaintProbeFailures.Add(1)
		return reason
	}
	if !runtimeGateCAS(0, 1) {
		return "gate transition failed"
	}
	if reason := runLoweringProbe(); reason != "" {
		runtimeGateCAS(1, 3)
		telemetry.HeapTaintProbeFailures.Add(1)
		return reason
	}
	telemetry.SetHeapTaintMemory(reportMemory)
	go worker.run()
	return ""
}

func runProbe() (reason string) {
	defer func() {
		runtimeProbe(nil, 0)
		probeObject = nil
		if recover() != nil {
			reason = "probe: panic"
		}
	}()
	probeObject = new([64]byte)
	p := unsafe.Pointer(probeObject) //nolint:gosec // The probe object remains live while the runtime checks it.
	runtimeProbe(p, 64)
	if probeFailure == "panic" {
		panic("probe")
	}
	if probeFailure == "set" || !Set(p, 64, 1, Immutable) {
		return "probe: set"
	}
	if probeFailure == "may" || !MayHaveTaint(p, 64) {
		return "probe: may"
	}
	if probeFailure == "any" || !Any(p, 64) {
		return "probe: any"
	}
	var buf [MaxRanges]Range
	ranges := Ranges(p, 64, buf[:0])
	if probeFailure == "ranges" || len(ranges) != 1 || ranges[0].Off != 0 || ranges[0].Len != 64 || ranges[0].Origin != 1 {
		return "probe: ranges"
	}
	Clear(p, 64)
	if probeFailure == "clear" || MayHaveTaint(p, 64) || Any(p, 64) {
		return "probe: clear"
	}
	runtime.KeepAlive(probeObject)
	return ""
}
