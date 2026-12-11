// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"context"
	"encoding/json"
	"runtime"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// TestBoundedRuntimeWork runs the scenarios that count the work of the runtime-side code and of the wrappers:
// each has a fixed bound, whatever the size of the input.
func TestBoundedRuntimeWork(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("requires a woven build")
	}
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") || buildSettings()["-asan"] == "true" || buildSettings()["-msan"] == "true" {
		t.Skip("unsupported platform or sanitizer")
	}
	program := initProgram(t)
	t.Setenv("GOMAXPROCS", "2")
	for _, scenario := range []struct {
		name string
		// tracking is false for a scenario that starts the record pool itself.
		tracking bool
		args     []string
	}{
		{"sweep of a span with 1 024 dead tainted objects", true, []string{"sweep-fixture"}},
		{"sweep of an object with 10 000 cleanups", false, []string{"reuse-cleanup", "enabled"}},
		{"refill signal of the record pool", false, []string{"worker-refill", "67108864"}},
		{"quoted value of 1 MiB", true, []string{"quote-budget"}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			if scenario.tracking {
				t.Setenv("DD_IAST_ENABLED", "true")
				t.Setenv(heapranges.EnvVarTrackingEnabled, "true")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			output, err := runInit(t, initCommand(ctx, program, scenario.args...))
			if err != nil {
				t.Fatalf("program: %v: %s", err, output)
			}
			var result struct {
				ReuseError  string `json:"reuse_error"`
				BoundError  string `json:"bound_error"`
				MapOK       bool   `json:"map_ok"`
				QueuesValid bool   `json:"queues_valid"`
				Ready       uint32 `json:"ready"`
			}
			if err := json.Unmarshal(output, &result); err != nil || result.ReuseError != "" || result.BoundError != "" {
				t.Fatalf("result: %s: %v", output, err)
			}
			if scenario.args[0] == "worker-refill" && (!result.MapOK || !result.QueuesValid || result.Ready != 2) {
				t.Fatalf("refill: %s", output)
			}
		})
	}
}
