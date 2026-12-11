// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func testOperations(t *testing.T, scenario string) {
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
	t.Setenv("DD_IAST_ENABLED", "true")
	t.Setenv(heapranges.EnvVarTrackingEnabled, "true")
	t.Setenv(heapranges.EnvVarMemoryLimit, "67108864")
	t.Setenv("GOMAXPROCS", "2")
	output, err := runInit(t, initCommand(context.Background(), initProgram(t), scenario))
	if err != nil {
		t.Fatalf("init program: %v", err)
	}
	var got struct {
		Enabled      bool `json:"enabled"`
		OperationsOK bool `json:"operations_ok"`
		AtomicsOK    bool `json:"atomics_ok"`
		Atomics      bool `json:"atomics"`
	}
	if err := json.Unmarshal(output, &got); err != nil || !got.Enabled || !got.OperationsOK || !got.AtomicsOK {
		t.Fatalf("operations %q: %v", output, err)
	}
	if runtime.GOARCH == "arm64" && strings.Contains(","+os.Getenv("GODEBUG")+",", ",cpu.atomics=off,") && got.Atomics {
		t.Fatal("runtime atomics remain enabled")
	}
}

func TestSetCopyClear(t *testing.T) {
	testOperations(t, "set-copy-clear")
}

func TestConcurrentNeighbours(t *testing.T) {
	testOperations(t, "concurrent-neighbours")
}
