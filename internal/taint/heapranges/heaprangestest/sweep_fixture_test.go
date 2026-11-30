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

func TestSweepFixture(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("requires a woven build")
	}
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") || buildSettings()["-asan"] == "true" || buildSettings()["-msan"] == "true" {
		t.Skip("unsupported platform or sanitizer")
	}
	program := initProgram(t)
	t.Setenv("DD_IAST_ENABLED", "true")
	t.Setenv(heapranges.EnvVarTrackingEnabled, "true")
	t.Setenv("GOMAXPROCS", "2")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	output, err := runInit(t, initCommand(ctx, program, "sweep-fixture"))
	if err != nil {
		t.Fatalf("sweep fixture program: %v: %s", err, output)
	}
	var result struct {
		ReuseError string `json:"reuse_error"`
	}
	if err := json.Unmarshal(output, &result); err != nil || result.ReuseError != "" {
		t.Fatalf("sweep fixture result: %s: %v", output, err)
	}
}
