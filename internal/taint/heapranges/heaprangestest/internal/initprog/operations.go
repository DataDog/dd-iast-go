// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

var operationObjects []*[64]byte

func exerciseSetCopyClear() bool {
	if !heapranges.Enabled() || !heapranges.StartOwner(3, 5) {
		return false
	}
	operationObjects = []*[64]byte{new([64]byte), new([64]byte)}
	source, target := unsafe.Pointer(operationObjects[0]), unsafe.Pointer(operationObjects[1])
	origin := setOrigin(3, 5, 1)
	if heapranges.Any(source, 64) || heapranges.Any(target, 64) || !heapranges.Set(unsafe.Add(source, 8), 16, origin, heapranges.Immutable) {
		return false
	}
	copy(operationObjects[1][:], operationObjects[0][:])
	if !heapranges.Copy(target, source, 64, heapranges.Immutable, heapranges.OwnerOf(3, 5)) {
		return false
	}
	var buf [heapranges.MaxRanges]heapranges.Range
	want := []heapranges.Range{{Off: 8, Len: 16, Origin: origin}}
	if !slices.Equal(heapranges.Ranges(target, 64, buf[:0]), want) {
		return false
	}
	heapranges.Clear(unsafe.Add(target, 12), 8)
	want = []heapranges.Range{{Off: 8, Len: 4, Origin: origin}, {Off: 20, Len: 4, Origin: origin}}
	if !slices.Equal(heapranges.Ranges(target, 64, buf[:0]), want) || !heapranges.Any(source, 64) {
		return false
	}
	heapranges.Clear(target, 64)
	return !heapranges.Any(target, 64) && heapranges.Any(source, 64)
}

func exerciseConcurrentNeighbours() bool {
	if !heapranges.Enabled() || knobs.SpanIdentity == nil || !heapranges.StartOwner(3, 5) {
		return false
	}
	operationObjects = make([]*[64]byte, 256)
	bySpan := make(map[uintptr]*[64]byte)
	var neighbours [2]*[64]byte
	for i := range operationObjects {
		object := new([64]byte)
		operationObjects[i] = object
		span := knobs.SpanIdentity(unsafe.Pointer(object))
		if other := bySpan[span]; span != 0 && other != nil {
			neighbours = [2]*[64]byte{other, object}
			break
		}
		bySpan[span] = object
	}
	if neighbours[0] == nil {
		return false
	}
	var failed atomic.Bool
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range neighbours {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			p := unsafe.Pointer(neighbours[index])
			origin := setOrigin(3, 5, uint64(index+1))
			var buf [heapranges.MaxRanges]heapranges.Range
			<-start
			for range 100 {
				if !heapranges.Set(p, 64, origin, heapranges.Immutable) || !slices.Equal(heapranges.Ranges(p, 64, buf[:0]), []heapranges.Range{{Len: 64, Origin: origin}}) {
					failed.Store(true)
					return
				}
				heapranges.Clear(p, 64)
				if heapranges.Any(p, 64) {
					failed.Store(true)
					return
				}
			}
		}(i)
	}
	close(start)
	wg.Wait()
	runtime.KeepAlive(operationObjects)
	return !failed.Load()
}
