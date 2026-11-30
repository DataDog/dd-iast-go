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
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestCircuitBreaker(t *testing.T) {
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
	t.Setenv("DD_IAST_ENABLED", "true")
	// The heartbeat drains the counters that this test checks.
	t.Setenv("DD_IAST_TELEMETRY_VERBOSITY", "OFF")
	t.Setenv(heapranges.EnvVarTrackingEnabled, "true")
	t.Setenv(heapranges.EnvVarMemoryLimit, "1048576")
	t.Setenv("GOMAXPROCS", "2")
	for _, mode := range []string{"armed", "live", "recover", "off", "invariant"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			output, err := runInit(t, exec.CommandContext(ctx, program, "breaker", mode))
			if err != nil {
				t.Fatalf("breaker program: %v", err)
			}
			var got struct {
				Error string `json:"breaker_error"`
			}
			if err := json.Unmarshal(output, &got); err != nil || got.Error != "" {
				t.Fatalf("breaker program: %s: %v", output, err)
			}
		})
	}
}
