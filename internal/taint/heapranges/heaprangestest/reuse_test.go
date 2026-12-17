// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func TestClearBeforeReuse(t *testing.T) {
	testReuse(t, "reuse", "2", map[string]string{"enabled": "enabled", "disabled": "disabled"})
	testReuse(t, "reuse-cleanup", "2", map[string]string{"live cleanup and dead neighbor": "enabled", "cleanup sweep hook disabled": "disabled", "retained neighbor control": "retained", "partially retained neighbors": "partially-retained"})
	testReuse(t, "reuse-table", "2", map[string]string{"detached table": "detached", "stale table": "stale"})
	testReuse(t, "reuse-nonheap", "2", map[string]string{"stack static and manual": "nonheap"})
	testReuse(t, "reuse-model", "2", map[string]string{"random range model": "model"})
	testArenaReuse(t)
	if strconv.IntSize == 64 && buildSettings()["-race"] != "true" {
		testReuse(t, "reuse-large", "2", map[string]string{"4 GiB object": "large"})
	}
	sizes := map[string]string{}
	for _, size := range []int{8, 16, 32, 64, 256, 1024, 4096, 32768, 131072, 1048576} {
		sizes[strconv.Itoa(size)+" bytes"] = strconv.Itoa(size)
	}
	testReuse(t, "reuse-matrix", "2", sizes)
	if buildSettings()["-race"] != "true" {
		testReuse(t, "tiny", "2", map[string]string{"tiny block finalizer": "enabled"})
	}
}

func TestClearBeforeFreegc(t *testing.T) {
	if !build.Instrumented() || knobs.FreegcEnabled == nil || !knobs.FreegcEnabled() {
		if os.Getenv("DD_IAST_EXPECT_FREEGC_COMPILER") == "1" {
			t.Fatal("requires woven runtimefreegc")
		}
		t.Skip("requires woven runtimefreegc")
	}
	testReuse(t, "freegc", "1", map[string]string{"real free clears": "enabled", "hook off keeps": "disabled", "refused free": "refused"})
	if os.Getenv("DD_IAST_EXPECT_FREEGC_COMPILER") != "1" {
		t.Run("append compiler", func(t *testing.T) { t.Skip("needs a compiler built with GOEXPERIMENT=runtimefreegc") })
		return
	}
	testAppendReuse(t)
}

var appendAllocations [8][]byte

//go:noinline
func appendGrow(n int) int {
	var s []byte
	for i := 0; i < n; i++ {
		s = append(s, byte(i))
	}
	return len(s)
}

//go:noinline
func keepSlice([]byte) {}

//go:noinline
func appendGrowAliased(n int) int {
	var s []byte
	for i := 0; i < n; i++ {
		s = append(s, byte(i))
		keepSlice(s)
	}
	return len(s)
}

func testAppendReuse(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		name string
		want string
		deny string
	}{
		{"appendGrow", "runtime.growsliceNoAlias", ""},
		{"appendGrowAliased", "runtime.growslice", "runtime.growsliceNoAlias"},
	} {
		output, err := toolCommand(context.Background(), "go", "tool", "objdump", "-s", `heaprangestest(_test)?\.`+tc.name+`$`, os.Args[0]).CombinedOutput()
		if err != nil || !strings.Contains(string(output), tc.want) || (tc.deny != "" && strings.Contains(string(output), tc.deny)) {
			t.Fatalf("objdump %s: %v\n%s", tc.name, err, output)
		}
	}
	if knobs.WatchReusable == nil || knobs.ReadReusable == nil || knobs.SetGate == nil || knobs.Gate == nil || knobs.ClearHooksOff == nil {
		t.Fatal("missing reusable allocation controls")
	}
	for _, tc := range []struct {
		name     string
		aliased  bool
		disabled bool
	}{
		{"append path reaches the hook", false, false},
		{"aliased append does not free", true, false},
		{"hook off records nothing", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			gc := debug.SetGCPercent(-1)
			limit := debug.SetMemoryLimit(math.MaxInt64)
			defer debug.SetGCPercent(gc)
			defer debug.SetMemoryLimit(limit)
			gate := knobs.Gate()
			knobs.SetGate(1)
			defer knobs.SetGate(gate)
			if tc.disabled {
				knobs.ClearHooksOff(2)
				defer knobs.ClearHooksOff(0)
			}
			knobs.WatchReusable(true)
			var length int
			if tc.aliased {
				length = appendGrowAliased(4096)
			} else {
				length = appendGrow(4096)
			}
			knobs.WatchReusable(false)
			var addresses [256]uintptr
			count := knobs.ReadReusable(&addresses)
			var reused bool
			if !tc.aliased && !tc.disabled {
				for i, size := 0, 16; i < len(appendAllocations); i, size = i+1, size*2 {
					appendAllocations[i] = make([]byte, size)
					address := uintptr(addr(&appendAllocations[i][0]))
					for j := uint32(0); j < count; j++ {
						reused = reused || address == addresses[j]
					}
				}
			}
			if length != 4096 || (tc.aliased || tc.disabled) && count != 0 || !tc.aliased && !tc.disabled && (count < 3 || !reused) {
				t.Fatalf("length=%d watched=%d reused=%t", length, count, reused)
			}
		})
	}
}

func testReuse(t *testing.T, scenario, procs string, modes map[string]string) {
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
	program := initProgram(t)
	t.Setenv("GOMAXPROCS", procs)
	for name, mode := range modes {
		t.Run(name, func(t *testing.T) {
			deadline := 30 * time.Second
			if scenario == "reuse-large" {
				deadline = 120 * time.Second
			}
			ctx, cancel := context.WithTimeout(context.Background(), deadline)
			defer cancel()
			cmd := initCommand(ctx, program, scenario, mode)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			output, err := runInit(t, cmd)
			if err != nil {
				t.Fatalf("reuse program: %v: %s%s", err, output, stderr.String())
			}
			var result struct {
				ReuseError string `json:"reuse_error"`
			}
			if err := json.Unmarshal(output, &result); err != nil {
				t.Fatalf("reuse program: %s: %v", output, err)
			}
			if scenario == "reuse-cleanup" && mode == "retained" {
				if result.ReuseError != "dead neighbor slot still allocated after GC" {
					t.Fatalf("retained neighbor control: %s", output)
				}
			} else if result.ReuseError != "" {
				t.Fatalf("reuse program: %s", output)
			}
		})
	}
}
