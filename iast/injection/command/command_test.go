// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package command_test

import (
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"testing"

	_ "github.com/DataDog/dd-iast-go/iast/injection/command"
	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/testutil/sinktest"
)

func TestSinkProbe(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	if os.Getenv("IAST_SINK_PROBE_CHILD") == "1" {
		info, ok := debug.ReadBuildInfo()
		if !ok {
			t.Fatal("missing build settings")
		}
		supported := sinktest.TrackingSupported(runtime.GOOS, runtime.GOARCH, info.Settings)
		if got := heapranges.Enabled(); got != supported {
			t.Fatalf("tracking enabled = %t, want %t", got, supported)
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSinkProbe$") //nolint:gosec // The test runs its own binary.
	cmd.Env = append(os.Environ(), "IAST_SINK_PROBE_CHILD=1", "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true", "DD_IAST_TAINT_MEMORY_LIMIT=67108864")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("probe: %v: %s", err, output)
	}
}
