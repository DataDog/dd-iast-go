// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestEscapeProgramRuns builds the program of the escape check with no tool, and runs it: the calls whose
// compiler decisions the check compares are calls that work. In a coverage run, the program writes its coverage
// data where the run collects it.
func TestEscapeProgramRuns(t *testing.T) {
	coverage := os.Getenv("DD_IAST_TEST_GOCOVERDIR")
	args := []string{"build"}
	if coverage != "" {
		args = append(args, "-cover", "-covermode=atomic", "-coverpkg="+escapeProgram)
	}
	// The ".exe" name runs on each platform.
	program := filepath.Join(t.TempDir(), "program.exe")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	// This build has no tool and uses the build cache of the test run: it does not need the build lock of the
	// machine, which a test run with no tool does not take.
	build := exec.CommandContext(ctx, "go", append(args, "-o", program, escapeProgram)...) //nolint:gosec // The arguments are fixed.
	build.Env = append(os.Environ(), "GOFLAGS=")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	run := exec.CommandContext(ctx, program) //nolint:gosec // The test runs the program that it built.
	if coverage != "" {
		run.Env = append(os.Environ(), "GOCOVERDIR="+coverage)
	}
	if output, err := run.CombinedOutput(); err != nil {
		t.Fatalf("the program failed: %v\n%s", err, output)
	}
}
