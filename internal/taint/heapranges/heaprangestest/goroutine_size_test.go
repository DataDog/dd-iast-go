// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"runtime"
	"sync"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
)

// newObjects runs allocate, and returns the size of the allocation class in which the runtime then made count
// new objects of 256 bytes or more. It returns 0 when no class, or more than 1 class, got that number.
func newObjects(count int, allocate func()) uint32 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	allocate()
	runtime.ReadMemStats(&after)
	class := uint32(0)
	for i := range after.BySize {
		if size := after.BySize[i].Size; size >= 256 && after.BySize[i].Mallocs-before.BySize[i].Mallocs >= uint64(count) { //nolint:gosec // The count is positive.
			if class != 0 {
				return 0
			}
			class = size
		}
	}
	return class
}

// goroutineClass starts batches of count goroutines that all wait on 1 channel, and returns the size of the
// allocation class of the goroutine structures of 1 batch. The first batches take the structures of the
// goroutines that ended before the call, which the runtime uses again. For the same reason, a loop that starts
// and joins 1 goroutine at a time does not show this class.
func goroutineClass(t *testing.T, count int) uint32 {
	t.Helper()
	release := make(chan struct{})
	var done sync.WaitGroup
	defer done.Wait()
	defer close(release)
	for range 16 {
		class := newObjects(count, func() {
			var started sync.WaitGroup
			started.Add(count)
			done.Add(count)
			for range count {
				go func() {
					started.Done()
					<-release
					done.Done()
				}()
			}
			started.Wait()
		})
		if class != 0 {
			return class
		}
	}
	t.Fatalf("no allocation class of 256 bytes or more got %d new objects for 1 batch of goroutines", count)
	return 0
}

// kept keeps the objects of objectClass on the heap.
var kept [][]unsafe.Pointer

// objectClass returns the size of the allocation class of an object of size bytes that has pointers, as the
// goroutine structure has. The runtime of each platform and build mode adds its own bytes to an allocation,
// so the class comes from allocations, not from a table of sizes.
func objectClass(t *testing.T, count int, size uintptr) uint32 {
	t.Helper()
	defer func() { kept = nil }()
	class := newObjects(count, func() {
		for range count {
			kept = append(kept, make([]unsafe.Pointer, size/unsafe.Sizeof(uintptr(0))))
		}
	})
	if class == 0 {
		t.Fatalf("no allocation class of 256 bytes or more got %d new objects of %d bytes", count, size)
	}
	return class
}

// TestGoroutineStructureKeepsItsAllocationClass checks the cost of the word that this module adds to the
// goroutine structure: each goroutine of the application pays for the allocation class of the structure, also
// with taint tracking off. The module adds 1 word of 8 bytes, and no more. In an Orchestrion build that word
// does not move the structure to a larger class, and a second field would. otelc adds its own fields before
// the word of this module, which then starts a larger class on some platforms: the test gives the 2 classes.
func TestGoroutineStructureKeepsItsAllocationClass(t *testing.T) {
	structure, word := testcontrol.GoroutineSize()
	if structure == 0 {
		t.Skip("the runtime of this build is not woven: the goroutine structure has no word of this module")
	}
	if word != 8 {
		t.Errorf("this module adds %d bytes to the goroutine structure, want 8", word)
	}
	const count = 4096
	got := goroutineClass(t, count)
	// The allocations of the test must be a model of the allocation of the structure.
	if model := objectClass(t, count, structure); model != got {
		t.Fatalf("the goroutine structure (%d bytes) is in the allocation class of %d bytes, and an object of the same size is in the class of %d bytes", structure, got, model)
	}
	without := objectClass(t, count, structure-word)
	t.Logf("%s: goroutine structure of %d bytes in the allocation class of %d bytes; without the %d bytes of this module: %d bytes", build.Tool(), structure, got, word, without)
	if build.Tool() == build.ToolOrchestrion && got != without {
		t.Errorf("the goroutine structure (%d bytes) is in the allocation class of %d bytes; without the %d bytes of this module it is in the class of %d bytes", structure, got, word, without)
	}
}
