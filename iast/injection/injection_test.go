// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package injection_test

import (
	"os"
	"os/exec"
	"testing"

	_ "github.com/DataDog/dd-iast-go/iast/injection"
	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestSinkProbe(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	if os.Getenv("IAST_SINK_PROBE_CHILD") == "1" {
		if !heapranges.Enabled() {
			t.Fatal("sink probe did not pass")
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSinkProbe$") //nolint:gosec // The test runs its own binary.
	cmd.Env = append(os.Environ(), "IAST_SINK_PROBE_CHILD=1", "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("probe: %v: %s", err, output)
	}
}
