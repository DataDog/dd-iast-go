// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"flag"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/config"
	_ "github.com/DataDog/dd-iast-go/internal/instrumentation/heartbeat" // Its start code turns the count on with the debug verbosity.
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

const executedChildEnv = "HEAPRANGES_EXECUTED_CHILD"

var (
	executedString string
	executedBytes  []byte
	executedRunes  []rune
	executedCap    int
)

//go:noinline
func executedConcat(a, b string) { executedString = a + b }

//go:noinline
func executedConcatBytes(a, b string) { executedBytes = []byte(a + b) }

//go:noinline
func executedBytesToString(a []byte) { executedString = string(a) }

//go:noinline
func executedStringToBytes(a string) { executedBytes = []byte(a) }

//go:noinline
func executedStringToRunes(a string) { executedRunes = []rune(a) }

//go:noinline
func executedRunesToString(a []rune) { executedString = string(a) }

//go:noinline
func executedGrow(a []byte) { executedBytes = append(a, 1) }

//go:noinline
func executedGrowBuffer(a []byte) {
	for range 2 {
		a = append(a, 1)
	}
	executedCap = cap(a)
	executedBytes = a
}

// executedChild runs the named test again in a child process that has taint tracking on, and reports whether
// the caller is that child process.
func executedChild(t *testing.T, env ...string) bool {
	t.Helper()
	if !build.Instrumented() {
		t.Skip("requires a woven build")
	}
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("unsupported platform")
	}
	settings := buildSettings()
	if settings["-asan"] == "true" || settings["-msan"] == "true" {
		t.Skip("unsupported sanitizer")
	}
	if os.Getenv(executedChildEnv) != "" {
		if !heapranges.Enabled() {
			t.Fatal("taint tracking is off in the child process")
		}
		return true
	}
	args := []string{"-test.run=^" + t.Name() + "$", "-test.v"}
	dir := os.Getenv("DD_IAST_TEST_GOCOVERDIR")
	if coverage := flag.Lookup("test.gocoverdir"); dir == "" && coverage != nil {
		dir = coverage.Value.String()
	}
	if dir != "" {
		args = append(args, "-test.gocoverdir="+dir)
	}
	cmd := exec.Command(os.Args[0], args...) //nolint:gosec // The test runs its own binary.
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, config.EnvVarTelemetryVerbosity+"=") {
			cmd.Env = append(cmd.Env, variable)
		}
	}
	cmd.Env = append(cmd.Env, executedChildEnv+"=1", "DD_IAST_ENABLED=true", heapranges.EnvVarTrackingEnabled+"=true",
		heapranges.EnvVarMemoryLimit+"=67108864", "DD_TRACE_STARTUP_LOGS=false", "DD_INSTRUMENTATION_TELEMETRY_ENABLED=false")
	cmd.Env = append(cmd.Env, env...)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child process: %v\n%s", err, output)
	}
	return false
}

func TestExecutedLowerings(t *testing.T) {
	if !executedChild(t, config.EnvVarTelemetryVerbosity+"=INFORMATION") {
		return
	}
	const slot, generation = 3, 5
	if !heapranges.StartOwner(slot, generation) {
		t.Fatal("cannot start the owner")
	}
	defer heapranges.EndOwner(slot, generation)
	owner := heapranges.OwnerOf(slot, generation)
	origin := heapranges.Origin(uint64(owner) | 1<<46)

	// Index 0 is the clean input, index 1 is the tainted input.
	var data [2][]byte
	var text [2]string
	var runes [2][]rune
	for i := range data {
		data[i] = make([]byte, 64)
		for j := range data[i] {
			data[i][j] = 'a'
		}
		text[i] = unsafe.String(&data[i][0], len(data[i])) //nolint:gosec // The string refers to the live slice.
		runes[i] = make([]rune, 32)
		for j := range runes[i] {
			runes[i][j] = 'b'
		}
	}
	if !heapranges.Set(unsafe.Pointer(&data[1][0]), 64, origin, heapranges.Immutable) || //nolint:gosec // The pointer and length describe the slice.
		!heapranges.Set(unsafe.Pointer(&runes[1][0]), 32*4, origin, heapranges.Immutable) { //nolint:gosec // Each rune has 4 bytes.
		t.Fatal("cannot label the tainted input")
	}

	// want is the number of hook invocations, for the clean input and for the tainted input.
	operations := []struct {
		name string
		run  func(input int)
		want [2]uint64
		// The race detector makes the compiler call growslice in place of growsliceBuf.
		skipWithRace bool
	}{
		{"concatstrings", func(i int) { executedConcat(text[i], text[i]) }, [2]uint64{1, 1}, false},
		{"concatbytes", func(i int) { executedConcatBytes(text[i], text[i]) }, [2]uint64{1, 1}, false},
		{"slicebytetostring", func(i int) { executedBytesToString(data[i]) }, [2]uint64{1, 1}, false},
		{"stringtoslicebyte", func(i int) { executedStringToBytes(text[i]) }, [2]uint64{1, 1}, false},
		{"stringtoslicerune", func(i int) { executedStringToRunes(text[i]) }, [2]uint64{1, 1}, false},
		{"slicerunetostring", func(i int) { executedRunesToString(runes[i]) }, [2]uint64{1, 1}, false},
		{"growslice", func(i int) { executedGrow(data[i][:64:64]) }, [2]uint64{1, 1}, false},
		{"growsliceBuf", func(i int) { executedGrowBuffer(data[i][:2:2]) }, [2]uint64{1, 1}, true},
		// The clean result does not fit in the stack buffer, so growsliceBuf calls growslice: 2 hook points.
		// With tainted input, the hook body makes that call with the token of growslice: it is not counted.
		{"growsliceBuf that calls growslice", func(i int) { executedGrowBuffer(data[i][:64:64]) }, [2]uint64{2, 1}, true},
	}
	increase := func(run func(int), input int) uint64 {
		before := heapranges.ExecutedLowerings()
		run(input)
		return heapranges.ExecutedLowerings() - before
	}
	defer heapranges.SetExecutedCount(false)
	defer heapranges.SetGoroutineOwner(heapranges.NoOwner)
	for _, op := range operations {
		if op.skipWithRace && buildSettings()["-race"] == "true" {
			continue
		}
		for input, kind := range []string{"clean", "tainted"} {
			heapranges.SetExecutedCount(true)
			heapranges.SetGoroutineOwner(owner)
			counted := increase(op.run, input)
			heapranges.SetGoroutineOwner(heapranges.NoOwner)
			noOwner := increase(op.run, input)
			heapranges.SetExecutedCount(false)
			heapranges.SetGoroutineOwner(owner)
			off := increase(op.run, input)
			heapranges.SetGoroutineOwner(heapranges.NoOwner)
			if counted != op.want[input] {
				t.Errorf("%s, %s input, with a request owner: %d invocations counted, want %d", op.name, kind, counted, op.want[input])
			}
			if noOwner != 0 {
				t.Errorf("%s, %s input, with no request owner: %d invocations counted, want 0", op.name, kind, noOwner)
			}
			if off != 0 {
				t.Errorf("%s, %s input, with the count off: %d invocations counted, want 0", op.name, kind, off)
			}
		}
	}
	runtime.KeepAlive(data)
	runtime.KeepAlive(runes)
}

func TestExecutedCountFollowsVerbosity(t *testing.T) {
	for name, want := range map[string]uint64{"DEBUG": 1, "default": 0} {
		t.Run(name, func(t *testing.T) {
			var env []string
			if name != "default" {
				env = append(env, config.EnvVarTelemetryVerbosity+"="+name)
			}
			if !executedChild(t, env...) {
				return
			}
			const slot, generation = 4, 6
			if !heapranges.StartOwner(slot, generation) {
				t.Fatal("cannot start the owner")
			}
			defer heapranges.EndOwner(slot, generation)
			a := string(make([]byte, 64))
			heapranges.SetGoroutineOwner(heapranges.OwnerOf(slot, generation))
			before := heapranges.ExecutedLowerings()
			executedConcat(a, a)
			got := heapranges.ExecutedLowerings() - before
			heapranges.SetGoroutineOwner(heapranges.NoOwner)
			if got != want {
				t.Errorf("%d invocations counted, want %d", got, want)
			}
		})
	}
}
