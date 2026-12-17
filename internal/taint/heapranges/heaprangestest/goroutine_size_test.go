// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/build"
)

// goroutineClass starts batches of count goroutines that all wait on 1 channel, and returns the size of the
// allocation class in which the runtime made count new objects of 256 bytes or more for 1 batch: the class of
// the goroutine structure. The first batches take the structures of the goroutines that ended before the call,
// which the runtime uses again. For the same reason, a loop that starts and joins 1 goroutine at a time does
// not show this class.
func goroutineClass(t *testing.T, count int) uint32 {
	t.Helper()
	release := make(chan struct{})
	var done sync.WaitGroup
	defer done.Wait()
	defer close(release)
	for range 16 {
		var before, after runtime.MemStats
		var started sync.WaitGroup
		started.Add(count)
		done.Add(count)
		runtime.ReadMemStats(&before)
		for range count {
			go func() {
				started.Done()
				<-release
				done.Done()
			}()
		}
		started.Wait()
		runtime.ReadMemStats(&after)
		class := uint32(0)
		for i := range after.BySize {
			if size := after.BySize[i].Size; size >= 256 && after.BySize[i].Mallocs-before.BySize[i].Mallocs >= uint64(count) { //nolint:gosec // The count is positive.
				if class != 0 {
					t.Fatalf("2 allocation classes (%d and %d bytes) got %d new objects", class, size, count)
				}
				class = size
			}
		}
		if class != 0 {
			return class
		}
	}
	t.Fatalf("no allocation class of 256 bytes or more got %d new objects for 1 batch of goroutines", count)
	return 0
}

// goroutineClasses has, for each Go minor and each tool, the allocation class of the goroutine structure of a
// build with the 1 word that this module adds to it. With Orchestrion it is the class of a build with no
// instrumentation; otelc adds its own fields. Each goroutine of the application pays for this class, also with
// taint tracking off: a change that adds a field to the structure must not move it to a larger class.
var goroutineClasses = map[string]map[string]uint32{
	"go1.26": {build.ToolOrchestrion: 480, build.ToolOtelc: 576},
	"go1.27": {build.ToolOrchestrion: 480, build.ToolOtelc: 576},
}

func TestGoroutineStructureKeepsItsAllocationClass(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skipf("no approved class for %s", runtime.GOARCH)
	}
	minor := ""
	for candidate := range goroutineClasses {
		if rest, found := strings.CutPrefix(runtime.Version(), candidate); found && (rest == "" || rest[0] < '0' || rest[0] > '9') {
			minor = candidate
		}
	}
	if minor == "" {
		t.Skipf("no approved class for %s", runtime.Version())
	}
	want := goroutineClasses[minor][build.Tool()]
	if got := goroutineClass(t, 4096); got != want {
		t.Errorf("%s with %s: the goroutine structure is in the allocation class of %d bytes, want %d", minor, build.Tool(), got, want)
	}
}
