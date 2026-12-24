// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/testutil/nestedbuild"
)

type loweringAllocation struct {
	Allocs float64
	Bytes  uint64
}

func loweringAllocations(t *testing.T, program, mode string) map[string]loweringAllocation {
	t.Helper()
	cmd := initCommand(context.Background(), program, "alloc", mode)
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("allocation program %s: %v", mode, err)
	}
	var result map[string]loweringAllocation
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("allocation output: %v: %s", err, output)
	}
	if len(result) != 8 {
		t.Fatalf("allocation output has %d operations", len(result))
	}
	return result
}

func checkLoweringAllocationEscapes(plain, woven []byte) error {
	baseline, err := escapeDecisions(plain)
	if err != nil {
		return err
	}
	actual, err := escapeDecisions(woven)
	if err != nil {
		return err
	}
	counts := make(map[string]int)
	for _, line := range baseline {
		if strings.Contains(line, "/lowerprog/") && (strings.Contains(line, "escapes to heap") || strings.Contains(line, "moved to heap")) {
			counts[line]++
		}
	}
	for _, line := range actual {
		if strings.Contains(line, "/lowerprog/") && (strings.Contains(line, "escapes to heap") || strings.Contains(line, "moved to heap")) {
			counts[line]--
			if counts[line] < 0 {
				return fmt.Errorf("new escape: %s", line)
			}
		}
	}
	return nil
}

func loweringEscapeOverlay(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs("internal/lowerprog/main.go")
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path) //nolint:gosec // The path names a local test program.
	if err != nil {
		t.Fatal(err)
	}
	const before = "func concat(a, b string) { stringResult = a + b }"
	const after = "func concat(a, b string) { var control byte; loweringEscapeControl(unsafe.Pointer(&control)); stringResult = a + b }"
	source := strings.Replace(string(original), before, after, 1)
	if source == string(original) {
		t.Fatal("escape control did not change the source")
	}
	source += "\n//go:linkname loweringEscapeControl runtime.noescape\nfunc loweringEscapeControl(unsafe.Pointer) unsafe.Pointer\n"
	dir := t.TempDir()
	file := filepath.Join(dir, "main.go")
	if err := os.WriteFile(file, []byte(source), 0o600); err != nil { //nolint:gosec // The path is inside the test directory.
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]map[string]string{"Replace": {path: file}})
	if err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlay, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return overlay
}

func TestLoweringAllocationsMatchUnwoven(t *testing.T) {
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
	t.Setenv("DD_IAST_ENABLED", "true")
	t.Setenv(heapranges.EnvVarTrackingEnabled, "true")
	t.Setenv(heapranges.EnvVarMemoryLimit, "67108864")
	t.Setenv("DD_TRACE_STARTUP_LOGS", "false")
	t.Setenv("DD_INSTRUMENTATION_TELEMETRY_ENABLED", "false")
	t.Setenv("GOMAXPROCS", "1")
	woven := nestedProgram(t, "lowerprog", "")
	plain := filepath.Join(t.TempDir(), "plain")
	args := []string{"build"}
	if buildSettings()["-race"] == "true" {
		args = append(args, "-race")
	}
	args = append(args, "-o", plain, "./internal/lowerprog")
	cmd := toolCommand(context.Background(), filepath.Join(goRoot(t), "bin", "go"), args...)
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	if output, err := nestedbuild.CombinedOutput(t, "unwoven lowerprog", 5*time.Minute, cmd); err != nil {
		t.Fatalf("build unwoven program: %v: %s", err, output)
	}
	toolPath, err := toolCommand(context.Background(), "go", "tool", "-n", build.Tool()).Output()
	if err != nil {
		t.Fatalf("find instrumentation tool: %v", err)
	}
	cache := t.TempDir()
	plainEscapes := buildLowering(t, "go", runtime.GOOS, runtime.GOARCH, cache, loweringEscapeFlags())
	wovenEscapes := buildLowering(t, strings.TrimSpace(string(toolPath)), runtime.GOOS, runtime.GOARCH, cache, loweringEscapeFlags())
	if err := checkLoweringAllocationEscapes(plainEscapes, wovenEscapes); err != nil {
		t.Fatal(err)
	}
	control := buildLowering(t, "go", runtime.GOOS, runtime.GOARCH, cache, append([]string{"-overlay=" + loweringEscapeOverlay(t)}, loweringEscapeFlags()...))
	if err := checkLoweringAllocationEscapes(plainEscapes, control); err == nil || !strings.Contains(err.Error(), "control") {
		t.Fatalf("escape negative control did not fail: %v", err)
	}
	want := loweringAllocations(t, plain, "off")
	for _, mode := range []string{"off", "armed", "live"} {
		t.Run(mode, func(t *testing.T) {
			got := loweringAllocations(t, woven, mode)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("allocations = %v; unwoven = %v", got, want)
			}
		})
	}
}
