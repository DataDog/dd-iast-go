// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package propagation holds the targets of the hooks that keep taint ranges through standard library functions
// that copy bytes with no runtime hook.
package propagation

import (
	"io"
	"math/bits"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

const (
	readAllToken = 33
	// probeToken makes the self-test go through the wrapper with no request owner.
	probeToken = 34
)

// readAllReady mirrors the flag that the io.ReadAll hook reads in the runtime.
var readAllReady atomic.Bool

func setReady(ready bool) {
	readAllReady.Store(ready)
	heapranges.SetReadAllReady(ready)
}

// The declarations that the tools add to io set this.
var ioWoven bool

// observer records the ranges of each read of one io.ReadAll call by output offset. It keeps no read buffer.
type observer struct {
	reader io.Reader
	log    heapranges.RangeLog
	read   uint64
}

func (o *observer) Read(p []byte) (int, error) {
	n, err := o.reader.Read(p)
	switch {
	case n > 0 && n <= len(p):
		o.log.Record(unsafe.Pointer(unsafe.SliceData(p)), uintptr(n), o.read) //nolint:gosec // The slice stays live through the call.
		o.read += uint64(n)
	case n != 0:
		// The reader broke its contract: the offsets of the later bytes are not known.
		o.log.Stop(o.read)
	}
	return n, err
}

// observerSet bounds the memory of the wrapper: a call that finds no free observer runs the original function.
type observerSet struct {
	busy      atomic.Uint64
	observers [heapranges.MaxOwners]observer
}

var (
	observers atomic.Pointer[observerSet]
	claims    atomic.Uint64
)

func allObservers() *observerSet {
	set := observers.Load()
	if set == nil {
		observers.CompareAndSwap(nil, new(observerSet))
		set = observers.Load()
	}
	return set
}

func claimObserver() (*observerSet, int) {
	set := allObservers()
	for attempt := 0; attempt < 4; attempt++ {
		busy := set.busy.Load()
		if busy == ^uint64(0) {
			break
		}
		index := bits.TrailingZeros64(^busy)
		if set.busy.CompareAndSwap(busy, busy|1<<index) {
			claims.Add(1)
			return set, index
		}
	}
	return nil, 0
}

func (set *observerSet) release(index int) {
	o := &set.observers[index]
	o.reader, o.read = nil, 0
	o.log.Reset()
	set.busy.And(^(uint64(1) << index))
}

// EnterReadAll reports whether the io.ReadAll hook wraps the current call. It returns false in the call that the
// wrapper itself makes to the original function, and for a goroutine that has no request owner.
func EnterReadAll(token uint8) bool {
	if heapranges.TakeGoroutineToken(token) {
		return false
	}
	if heapranges.TakeGoroutineToken(probeToken) {
		return true
	}
	return heapranges.Enabled() && heapranges.GoroutineOwner() != heapranges.NoOwner
}

// ReadAll calls the original io.ReadAll and puts the ranges of each read on the result. io.ReadAll builds a
// result of several chunks with a copy that has no runtime hook.
func ReadAll(r io.Reader) ([]byte, error) {
	countReaderCall()
	set, index := claimObserver()
	if set == nil {
		telemetry.TaintDropped[telemetry.OwnerBusy].Add(1)
		heapranges.SetGoroutineToken(readAllToken)
		return io.ReadAll(r)
	}
	// The observer goes back also when the reader panics.
	defer set.release(index)
	o := &set.observers[index]
	o.reader = r
	heapranges.SetGoroutineToken(readAllToken)
	result, err := io.ReadAll(o)
	if len(result) != 0 {
		o.log.Apply(unsafe.Pointer(unsafe.SliceData(result)), uintptr(len(result)), heapranges.Exposed, heapranges.GoroutineOwner()) //nolint:gosec // The result stays live through the call.
	}
	return result, err
}

func init() {
	knobs.ReadAllHookPoints = readAllHookPoints
	knobs.Ready = readAllReady.Load
	knobs.FailSelfTest = func() {
		probeFailure = "readall"
		startReadAll()
	}
	knobs.Claims = claims.Load
	knobs.FreeObservers = func() int {
		if set := observers.Load(); set != nil {
			return bits.OnesCount64(^set.busy.Load())
		}
		return heapranges.MaxOwners
	}
	knobs.HoldObservers = func() func() {
		set := allObservers()
		held := ^set.busy.Swap(^uint64(0))
		return func() { set.busy.And(^held) }
	}
}
