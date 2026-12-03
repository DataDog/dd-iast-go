// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestBypassToken(t *testing.T) {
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
	t.Setenv("GOMAXPROCS", "2")
	program := nestedProgram(t, "lowerprog", "")
	if output, err := initCommand(context.Background(), program).CombinedOutput(); err != nil {
		t.Fatalf("lowering program: %v: %s", err, output)
	}
	// The race build does not emit growsliceBuf.
	if settings["-race"] == "true" {
		return
	}
	cmd := toolCommand(context.Background(), "go", "tool", "objdump", "-s", "^main.growBuffer$", program)
	output, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "runtime.growsliceBuf") {
		t.Fatalf("growsliceBuf call missing: %v: %s", err, output)
	}
}
