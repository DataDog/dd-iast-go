// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"context"
	"runtime"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestUnsafeContexts(t *testing.T) {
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
	t.Setenv("DD_INSTRUMENTATION_TELEMETRY_ENABLED", "false")
	t.Setenv("GOMAXPROCS", "2")
	program := nestedProgram(t, "lowerprog", "")
	for _, name := range []string{"g0", "signal-stack", "lock-held", "mallocgc", "mallocing-only"} {
		t.Run(name, func(t *testing.T) {
			if output, err := initCommand(context.Background(), program, "unsafe", name).CombinedOutput(); err != nil {
				t.Fatalf("unsafe program: %v: %s", err, output)
			}
		})
	}
}
