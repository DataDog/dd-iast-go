// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"runtime"
	"testing"
	"unsafe"
)

func TestUnavailableRuntimeHooks(t *testing.T) {
	if Enabled() {
		t.Skip("requires tracking off")
	}
	oldMay, oldAny := runtimeMayHaveTaint, runtimeAny
	oldSet, oldCopy, oldClear, oldMap, oldMark := runtimeSet, runtimeCopy, runtimeClear, runtimeMap, runtimeMark
	oldTake, oldReclaim := runtimeTakeReclaimBatch, runtimeReclaimBatch
	oldCAS, oldCounters := runtimeGateCAS, runtimeReadMemoryCounters
	defer func() {
		runtimeMayHaveTaint, runtimeAny = oldMay, oldAny
		runtimeSet, runtimeCopy, runtimeClear, runtimeMap, runtimeMark = oldSet, oldCopy, oldClear, oldMap, oldMark
		runtimeTakeReclaimBatch, runtimeReclaimBatch = oldTake, oldReclaim
		runtimeGateCAS, runtimeReadMemoryCounters = oldCAS, oldCounters
	}()
	runtimeGateCAS, runtimeReadMemoryCounters = nil, nil
	runtimeMayHaveTaint, runtimeAny = nil, nil
	runtimeSet, runtimeCopy, runtimeClear, runtimeMap, runtimeMark = nil, nil, nil, nil, nil
	runtimeTakeReclaimBatch, runtimeReclaimBatch = nil, nil
	var data [4]byte
	p := addr(&data[0])
	if MayHaveTaint(p, 4) || Any(p, 4) || Set(p, 4, 1, Immutable) || Copy(p, p, 4, Immutable, NoOwner) || Map(p, 4, nil, nil, Immutable, NoOwner) || Mark(p, 4, SQLInjectionMark) {
		t.Fatal("unavailable runtime hook reported success")
	}
	Clear(p, 4)
	reclaimOnce()
	Trip("unavailable")
	if got := ReadMemoryStats(); got != (MemoryStats{}) {
		t.Fatalf("unavailable counters: %+v", got)
	}
}

func TestGateUnavailable(t *testing.T) {
	if Enabled() {
		t.Skip("requires tracking off")
	}
	oldSettings := settings
	oldEnabled, oldCAS, oldPlatform, oldProbe := runtimeEnabled, runtimeGateCAS, runtimePlatformSupported, runtimeProbe
	defer func() {
		settings = oldSettings
		runtimeEnabled, runtimeGateCAS, runtimePlatformSupported, runtimeProbe = oldEnabled, oldCAS, oldPlatform, oldProbe
	}()
	settings.iastEnabled, settings.trackingEnabled, settings.memoryLimit = true, true, slabSize
	runtimeEnabled, runtimeGateCAS, runtimePlatformSupported, runtimeProbe = nil, nil, nil, nil
	if got := initializeGate(); got != "not woven" {
		t.Fatalf("missing hooks: %s", got)
	}
	runtimeEnabled = func() bool { return false }
	runtimeGateCAS = func(uint32, uint32) bool { return true }
	runtimePlatformSupported = func() bool { return false }
	runtimeProbe = func(unsafe.Pointer, uintptr) {}
	if got := initializeGate(); got != "unsupported platform" {
		t.Fatalf("unsupported platform: %s", got)
	}
	t.Run("insufficient memory", func(t *testing.T) {
		if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
			t.Skip("unsupported platform")
		}
		runtimePlatformSupported = func() bool { return true }
		settings.memoryLimit = 1
		if got := initializeGate(); got != "slab initialization failed" {
			t.Fatalf("insufficient memory: %s", got)
		}
	})
}

func TestWorkerFailurePaths(t *testing.T) {
	if Enabled() {
		t.Skip("requires tracking off")
	}
	oldPublish, oldReady := runtimePublishSlab, runtimeReadySlabs
	oldAllocate, oldSet, oldGate := runtimeAllocateUnits, runtimeSetQueue, runtimeGateState
	defer func() {
		runtimePublishSlab, runtimeReadySlabs = oldPublish, oldReady
		runtimeAllocateUnits, runtimeSetQueue, runtimeGateState = oldAllocate, oldSet, oldGate
	}()
	runtimeGateState = nil
	runtimePublishSlab = func(uintptr) bool { return true }
	runtimeReadySlabs = func() uint32 { return 0 }
	runtimeAllocateUnits = func(uint32) uint32 { return 0 }
	runtimeSetQueue = func(uint32, uint32) bool { return true }
	if worker, ok := newSlabWorker(1); ok || worker != nil {
		t.Fatal("worker accepted a limit below one slab")
	}
	allocator := newSlabAllocator(slabSize)
	allocator.account = func() {}
	allocator.mapFn = func() ([]byte, bool) { return make([]byte, slabSize), true }
	worker, ok := initializeSlabWorker(slabSize*maxSlabs+1, allocator)
	if ok || worker != nil {
		t.Fatal("worker accepted an allocation failure")
	}
	w := &slabWorker{allocator: newSlabAllocator(0)}
	if w.publishOne() || w.allocateQueues(1) {
		t.Fatal("worker accepted an unavailable slab")
	}
	runtimeGateState = func() uint32 { return 3 }
	if w.publishOne() {
		t.Fatal("worker published after the gate stopped")
	}
	runtimeGateState = nil
	runtimeReadySlabs = func() uint32 { return 2 }
	if w.publishOne() || w.allocateQueues(1) {
		t.Fatal("worker accepted a full ready queue")
	}
	runtimeReadySlabs = func() uint32 { return 0 }
	w.initial = [][]byte{make([]byte, slabSize)}
	if w.allocateQueues(1) {
		t.Fatal("worker accepted a second allocation failure")
	}
	runtimeAllocateUnits = func(uint32) uint32 { return 1 }
	runtimeSetQueue = func(uint32, uint32) bool { return false }
	if w.allocateQueues(1) {
		t.Fatal("worker accepted a queue publication failure")
	}
}
