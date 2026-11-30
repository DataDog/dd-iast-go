// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	testReuse(t, "reuse-cleanup", "2", map[string]string{"live cleanup and dead neighbor": "enabled", "cleanup sweep hook disabled": "disabled"})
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
			for attempt := 0; attempt < 3; attempt++ {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				cmd := initCommand(ctx, program, scenario, mode)
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				output, err := runInit(t, cmd)
				cancel()
				if err != nil {
					t.Fatalf("reuse program: %v: %s%s", err, output, stderr.String())
				}
				var result struct {
					ReuseError string `json:"reuse_error"`
				}
				if err := json.Unmarshal(output, &result); err != nil {
					t.Fatalf("reuse program: %s: %v", output, err)
				}
				if result.ReuseError == "" {
					return
				}
				if settings["-race"] != "true" || scenario != "memory-limit" || mode != "limit" || !retryAccountingShortfall(result.ReuseError) || attempt == 2 {
					t.Fatalf("reuse program: %s", output)
				}
				t.Logf("retry after runtime accounting changed: %s", result.ReuseError)
			}
		})
	}
}

// OtherSys includes runtime metadata that can move to other counters during the test.
func retryAccountingShortfall(message string) bool {
	var mapped, osMapped, delta uint64
	if _, err := fmt.Sscanf(message, "accounting: mapped=%d os=%d OtherSys delta=%d", &mapped, &osMapped, &delta); err != nil {
		return false
	}
	return mapped == 2<<20 && osMapped == mapped && delta < mapped && delta >= mapped-(8<<10)
}

func TestAccountingRetryControls(t *testing.T) {
	if !retryAccountingShortfall("accounting: mapped=2097152 os=2097152 OtherSys delta=2092544") {
		t.Fatal("small runtime accounting change was not retryable")
	}
	for _, message := range []string{
		"accounting: mapped=2097152 os=1048576 OtherSys delta=2092544",
		"accounting: mapped=2097152 os=2097152 OtherSys delta=1048576",
		"accounting: mapped=2097152 os=2097152 OtherSys delta=2097152",
		"no new buffer was allocated in the poisoned span",
	} {
		if retryAccountingShortfall(message) {
			t.Fatalf("unexpected retry for %q", message)
		}
	}
}
