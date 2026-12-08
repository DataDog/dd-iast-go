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
)

func TestSetLabelResult(t *testing.T) {
	testSetScenarios(t, []string{"label-result"})
}

func TestSetKeepsExposedPathOnRelabel(t *testing.T) {
	testSetScenarios(t, []string{"relabel-exposed-path"})
}

func TestSetRespectsOwnerLiveness(t *testing.T) {
	testSetScenarios(t, []string{"sensitive-conflict", "sensitive-no-snapshot", "sensitive-unknown", "sensitive-existing-conflict", "unregistered", "live", "reverse", "absorbing", "ended", "reused", "same", "unknown", "no-snapshot", "exposed", "exposed-cc", "pool-empty", "cas-failed", "drop-on-failure", "limit", "model", "end-race"})
}

func testSetScenarios(t *testing.T, scenarios []string) {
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
	t.Setenv("GOMAXPROCS", "2")
	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			output, err := runInit(t, initCommand(ctx, program, "set", scenario))
			if err != nil {
				t.Fatalf("init program: %v", err)
			}
			var got struct {
				Valid bool `json:"set_valid"`
			}
			if err := json.Unmarshal(output, &got); err != nil || !got.Valid {
				t.Fatalf("set result %q: %v", output, err)
			}
		})
	}
}
