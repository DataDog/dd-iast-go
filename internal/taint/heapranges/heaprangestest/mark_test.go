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

func TestMarkRanges(t *testing.T) {
	testMarkScenario(t, "ranges")
}

func TestMarkKeepsNeighbors(t *testing.T) {
	testMarkScenario(t, "neighbors")
}

func TestMarkSkipsUnknownAndConflict(t *testing.T) {
	testMarkScenario(t, "skips")
}

func TestMarkOnExposedMemory(t *testing.T) {
	testMarkScenario(t, "exposed")
}

func TestMarkFailurePoisons(t *testing.T) {
	testMarkScenario(t, "failure")
}

func TestMarkDoesNothingWhenOff(t *testing.T) {
	testMarkScenario(t, "off")
}

func TestMarkConcurrentWrites(t *testing.T) {
	testOperations(t, "concurrent-mark")
}

func testMarkScenario(t *testing.T, scenario string) {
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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	output, err := runInit(t, initCommand(ctx, program, "mark", scenario))
	if err != nil {
		t.Fatalf("init program: %v", err)
	}
	var got struct {
		Valid bool `json:"mark_valid"`
	}
	if err := json.Unmarshal(output, &got); err != nil || !got.Valid {
		t.Fatalf("mark result %q: %v", output, err)
	}
}
