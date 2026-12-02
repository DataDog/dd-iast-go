// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

import (
	"errors"
	"runtime"
	"runtime/debug"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

var heapWitnessObjects []*[64]byte

func heapSetAnyClear() error {
	heapWitnessObjects = []*[64]byte{new([64]byte)}
	defer func() { heapWitnessObjects = nil }()
	p := unsafe.Pointer(heapWitnessObjects[0]) //nolint:gosec // The sentinel passes its own witness object to the heap range API.
	if !heapranges.Set(p, 64, 1, heapranges.Immutable) || !heapranges.MayHaveTaint(p, 64) || !heapranges.Any(p, 64) {
		return errors.New("set or read failed")
	}
	heapranges.Clear(p, 64)
	if heapranges.MayHaveTaint(p, 64) || heapranges.Any(p, 64) {
		return errors.New("clear failed")
	}
	return nil
}

func heapSweepReuse() error {
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gc := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(gc)
	defer func() { heapWitnessObjects = nil }()
	dead := make(map[uintptr]bool, 512)
	anchors := make([]*[64]byte, 0, 512)
	defer func() { runtime.KeepAlive(anchors) }()
	heapWitnessObjects = make([]*[64]byte, 1024)
	for i := range heapWitnessObjects {
		value := new([64]byte)
		heapWitnessObjects[i] = value
		if i%2 == 0 {
			anchors = append(anchors, value)
			continue
		}
		p := unsafe.Pointer(value) //nolint:gosec // The sentinel passes its own witness object to the heap range API.
		if !heapranges.Set(p, 64, 1, heapranges.Immutable) {
			return errors.New("could not label objects")
		}
		dead[uintptr(p)] = true
	}
	heapWitnessObjects = nil
	runtime.GC()
	heapWitnessObjects = make([]*[64]byte, 0, 16384)
	for i := 0; i < cap(heapWitnessObjects); i++ {
		value := new([64]byte)
		heapWitnessObjects = append(heapWitnessObjects, value)
		p := unsafe.Pointer(value) //nolint:gosec // The sentinel passes its own witness object to the heap range API.
		if dead[uintptr(p)] {
			if heapranges.MayHaveTaint(p, 64) || heapranges.Any(p, 64) {
				return errors.New("reused object has taint")
			}
			return nil
		}
	}
	return errors.New("no object address was reused")
}
