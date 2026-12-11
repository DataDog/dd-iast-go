// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sql

import (
	"context"
	"database/sql"
	"os"
	"os/exec"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/injection"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestHooksReturnBeforeProbeWhenTrackingIsOff(t *testing.T) {
	if os.Getenv("IAST_HOOKS_OFF_CHILD") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHooksReturnBeforeProbeWhenTrackingIsOff$") //nolint:gosec // The test runs its own binary.
		cmd.Env = append(os.Environ(), "IAST_HOOKS_OFF_CHILD=1", "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=false")
		if dir := os.Getenv("DD_IAST_TEST_GOCOVERDIR"); dir != "" {
			cmd.Args = append(cmd.Args, "-test.gocoverdir="+dir)
		}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child: %v: %s", err, output)
		}
		return
	}
	if heapranges.Enabled() || hooksReady.Load() {
		t.Fatalf("tracking enabled = %t, hooks ready = %t, want false", heapranges.Enabled(), hooksReady.Load())
	}
	db := sql.OpenDB(probeConnector{})
	defer func() { _ = db.Close() }()
	// A hook that reaches the probe check takes the token, and Probe then reports true.
	if injection.Probe(0, func() error { _, err := db.ExecContext(context.Background(), "clean"); return err }) {
		t.Fatal("a SQL hook reached the probe check while taint tracking is off")
	}
}
