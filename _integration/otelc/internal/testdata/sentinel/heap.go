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

//go:noinline
func heapConcat(a, b string) string { return a + b }

func heapConcatCopy() error {
	heapWitnessObjects = []*[64]byte{new([64]byte), new([64]byte)}
	defer func() { heapWitnessObjects = nil }()
	const first = heapranges.Origin(1 | 1<<46)
	const second = heapranges.Origin(1 | 2<<46)
	for i, origin := range []heapranges.Origin{first, second} {
		p := unsafe.Pointer(heapWitnessObjects[i]) //nolint:gosec // The object remains live during the witness.
		if !heapranges.Set(p, 16, origin, heapranges.Immutable) {
			return errors.New("could not label input")
		}
	}
	a := unsafe.String(&heapWitnessObjects[0][0], 16) //nolint:gosec // Both objects remain live during the witness.
	b := unsafe.String(&heapWitnessObjects[1][0], 16) //nolint:gosec // Both objects remain live during the witness.
	result := heapConcat(a, b)
	p := unsafe.Pointer(unsafe.StringData(result)) //nolint:gosec // The result remains live during the witness.
	var buf [heapranges.MaxRanges]heapranges.Range
	ranges := heapranges.Ranges(p, uintptr(len(result)), buf[:])
	if len(ranges) != 2 || ranges[0].Off != 0 || ranges[0].Len != 16 || ranges[0].Origin != first || ranges[1].Off != 16 || ranges[1].Len != 16 || ranges[1].Origin != second {
		return errors.New("concatenation did not preserve both ranges")
	}
	runtime.KeepAlive(result)
	return nil
}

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
