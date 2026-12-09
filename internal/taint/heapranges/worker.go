// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"runtime"
	"sync/atomic"
	"time"
	"unsafe"
)

const (
	queueBytes    = 16 << 10
	unitBytes     = 64
	probeBytes    = 64 << 10
	maxProcessors = 1024
)

var (
	slabWorkerClaimed   atomic.Bool
	activeWorker        atomic.Pointer[slabWorker]
	initialWorkerQueues atomic.Uint32
	initialWorkerMapped atomic.Uint64
)

type slabWorker struct {
	allocator  *slabAllocator
	queueLimit uint32
	queues     atomic.Uint32
	paused     atomic.Bool
	initial    [][]byte
}

func newSlabWorker(limit uint64) (*slabWorker, bool) {
	if limit < slabSize || runtimePublishSlab == nil || runtimeReadySlabs == nil || runtimeTakeRefill == nil || runtimeAllocateUnits == nil || runtimeSetQueue == nil || !slabWorkerClaimed.CompareAndSwap(false, true) {
		return nil, false
	}
	worker, ok := initializeSlabWorker(limit, newSlabAllocator(limit))
	if ok {
		activeWorker.Store(worker)
	}
	return worker, ok
}

func initializeSlabWorker(limit uint64, allocator *slabAllocator) (*slabWorker, bool) {
	if limit > slabSize*maxSlabs {
		limit = slabSize * maxSlabs
	}
	queueLimit := limit / 4 / queueBytes
	if queueLimit > maxSlabs {
		queueLimit = maxSlabs
	}
	worker := &slabWorker{allocator: allocator, queueLimit: uint32(queueLimit)}
	target := worker.targetQueues()
	needed := (uint64(target)*queueBytes + probeBytes + slabSize - 1) / slabSize
	for i := uint64(0); i < needed; i++ {
		memory, ok := allocator.allocate()
		if !ok || len(memory) != slabSize {
			return nil, false
		}
		worker.initial = append(worker.initial, memory)
	}
	if !worker.allocateQueues(target) {
		return nil, false
	}
	for len(worker.initial) != 0 {
		if !worker.publishOne() {
			return nil, false
		}
	}
	initialWorkerQueues.Store(worker.queues.Load())
	initialWorkerMapped.Store(worker.allocator.mapped.Load())
	return worker, true
}

func (w *slabWorker) targetQueues() uint32 {
	count := min(runtime.GOMAXPROCS(0), maxProcessors)
	if count < 1 {
		count = 1
	}
	return min(uint32(count), w.queueLimit)
}

func (w *slabWorker) publishOne() bool {
	if runtimeGateState != nil && runtimeGateState() == 3 {
		return false
	}
	if runtimeReadySlabs() >= 2 {
		return false
	}
	var memory []byte
	if len(w.initial) != 0 {
		memory = w.initial[0]
		w.initial[0] = nil
		w.initial = w.initial[1:]
	} else {
		var ok bool
		memory, ok = w.allocator.allocate()
		if !ok || len(memory) != slabSize {
			return false
		}
	}
	return runtimePublishSlab(uintptr(unsafe.Pointer(&memory[0]))) //nolint:gosec // The runtime retains the mapped slab, which is never unmapped.
}

func (w *slabWorker) allocateQueues(target uint32) bool {
	for index := w.queues.Load(); index < target; index++ {
		entry := runtimeAllocateUnits(queueBytes / unitBytes)
		if entry == 0 {
			if runtimeReadySlabs() != 0 || !w.publishOne() {
				return false
			}
			entry = runtimeAllocateUnits(queueBytes / unitBytes)
			if entry == 0 {
				return false
			}
		}
		if !runtimeSetQueue(index, entry) {
			return false
		}
		w.queues.Store(index + 1)
	}
	return true
}

func (w *slabWorker) refillOnce() {
	if w.paused.Load() || (runtimeGateState != nil && runtimeGateState() == 3) {
		return
	}
	w.allocateQueues(w.targetQueues())
	if !runtimeTakeRefill() && runtimeReadySlabs() >= 2 {
		return
	}
	for runtimeReadySlabs() < 2 {
		if !w.publishOne() {
			return
		}
	}
}

func (w *slabWorker) run() {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		if runtimeGateState != nil && runtimeGateState() == 3 {
			if runtimeTripPending != nil && runtimeTripPending() {
				reportBreakerOnce("runtime invariant")
			}
			return
		}
		w.refillOnce()
		if !reclaimPaused.Load() {
			reclaimOnce()
		}
	}
}
