// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"context"
	"encoding/json"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func TestClearBeforeReuse(t *testing.T) {
	testReuse(t, "reuse", "2")
}

func TestClearBeforeFreegc(t *testing.T) {
	if !build.Instrumented() || knobs.FreegcEnabled == nil || !knobs.FreegcEnabled() {
		t.Skip("requires woven runtimefreegc")
	}
	testReuse(t, "freegc", "1")
}

func testReuse(t *testing.T, scenario, procs string) {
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
	for _, mode := range []string{"enabled", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			output, err := exec.CommandContext(ctx, program, scenario, mode).Output()
			if err != nil {
				t.Fatalf("reuse program: %v: %s", err, output)
			}
			var result struct {
				ReuseError string `json:"reuse_error"`
			}
			if err := json.Unmarshal(output, &result); err != nil || result.ReuseError != "" {
				t.Fatalf("reuse program: %s: %v", output, err)
			}
		})
	}
}
