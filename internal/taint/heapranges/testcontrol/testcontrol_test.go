// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package testcontrol_test

import (
	"flag"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
)

func TestProductionCodeDoesNotImportTestControl(t *testing.T) {
	const pkg = "github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
	cmd := exec.Command("go", "list", "-e", "-deps", "-tags=tools", ".", "./iast/...", "./instrumentation/...", "./taint")
	cmd.Dir = "../../../.."
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, output)
	}
	deps := strings.Fields(string(output))
	if !slices.Contains(deps, "github.com/DataDog/dd-iast-go/internal/taint/heapranges") {
		t.Fatalf("the dependency list does not have the heap range package: %d packages", len(deps))
	}
	if slices.Contains(deps, pkg) {
		t.Fatalf("production code depends on %s", pkg)
	}
}

// TestLoweringHookPointsWithoutRuntimeHooks checks the hook point count in the state of a build that has no
// runtime hooks.
func TestLoweringHookPointsWithoutRuntimeHooks(t *testing.T) {
	hookPoints := knobs.LoweringHookPoints
	t.Cleanup(func() { knobs.LoweringHookPoints = hookPoints })
	knobs.LoweringHookPoints = nil

	if got := testcontrol.LoweringHookPoints(); got != 0 {
		t.Errorf("%d hook points with no runtime hooks, want 0", got)
	}
}

func TestWaitForFreeMemory(t *testing.T) {
	if !testcontrol.WaitForFreeMemory(0, 0) {
		t.Error("a wait for 0 bytes failed")
	}
	if testcontrol.WaitForFreeMemory(1<<62, 10*time.Millisecond) {
		t.Error("a wait for more memory than a process can map passed")
	}
}

// objects keeps the test values on the heap: the heap range API hides its pointers from escape analysis.
var objects [][]byte

func heapObject(n int) unsafe.Pointer {
	value := make([]byte, n)
	for i := range value {
		value[i] = byte(i + 1)
	}
	objects = append(objects, value)
	return unsafe.Pointer(&value[0]) //nolint:gosec // The test passes its own object to the heap range API.
}

func TestTestControlKnobs(t *testing.T) {
	if !build.Instrumented() {
		if testcontrol.Available() {
			t.Fatal("the controls are available in a build that is not woven")
		}
		t.Skip("requires a woven build")
	}
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("unsupported platform")
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if (setting.Key == "-asan" || setting.Key == "-msan") && setting.Value == "true" {
				t.Skip("unsupported sanitizer")
			}
		}
	}
	if os.Getenv("TESTCONTROL_CHILD") == "" {
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestTestControlKnobs$"}, childCoverage()...)...) //nolint:gosec // The test runs its own binary.
		cmd.Env = append(os.Environ(), "TESTCONTROL_CHILD=1", "DD_IAST_ENABLED=true", heapranges.EnvVarTrackingEnabled+"=true")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child failed: %v\n%s", err, output)
		}
		return
	}
	if !heapranges.Enabled() || !testcontrol.Available() {
		t.Fatalf("enabled=%t available=%t", heapranges.Enabled(), testcontrol.Available())
	}
	const slot, generation = 3, 5
	if !heapranges.StartOwner(slot, generation) || !heapranges.AttachSnapshotArea(slot, generation) {
		t.Fatal("cannot start the owner")
	}
	origin := heapranges.Origin(uint64(heapranges.OwnerOf(slot, generation)) | 1<<46)
	var buf [heapranges.MaxRanges]heapranges.Range

	exposed := heapObject(64)
	if !heapranges.Set(exposed, 64, origin, heapranges.Exposed) {
		t.Fatal("cannot label exposed memory")
	}
	want := []heapranges.Range{{Len: 64, Origin: origin}}
	if got := heapranges.Ranges(exposed, 64, buf[:0]); !slices.Equal(got, want) {
		t.Fatalf("snapshot rule: %+v", got)
	}
	testcontrol.ObservedWritesOnly(true)
	if got := heapranges.Ranges(exposed, 64, buf[:0]); !slices.Equal(got, []heapranges.Range{{Len: 64}}) {
		t.Fatalf("observed-writes rule: %+v", got)
	}
	testcontrol.ObservedWritesOnly(false)
	if got := heapranges.Ranges(exposed, 64, buf[:0]); !slices.Equal(got, want) {
		t.Fatalf("snapshot rule again: %+v", got)
	}

	restore := testcontrol.ExhaustRecords()
	if heapranges.Set(heapObject(64), 64, origin, heapranges.Immutable) {
		restore()
		t.Fatal("a label was set with no record")
	}
	restore()
	if !heapranges.Set(heapObject(64), 64, origin, heapranges.Immutable) {
		t.Fatal("no label after the record pool was restored")
	}
}

// childCoverage returns the argument that makes a child process of the test binary write its coverage data
// where the coverage run of CI collects it.
func childCoverage() []string {
	dir := os.Getenv("DD_IAST_TEST_GOCOVERDIR")
	if dir == "" {
		if coverage := flag.Lookup("test.gocoverdir"); coverage != nil {
			dir = coverage.Value.String()
		}
	}
	if dir == "" {
		return nil
	}
	return []string{"-test.gocoverdir=" + dir}
}
