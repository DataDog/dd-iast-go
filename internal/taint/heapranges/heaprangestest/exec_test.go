// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

func initCommand(ctx context.Context, program string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, program, args...) //nolint:gosec // The test runs its own built program with test arguments.
	if dir := os.Getenv("DD_IAST_TEST_GOCOVERDIR"); dir != "" && filepath.Base(program) == executableName("initprog", runtime.GOOS) {
		cmd.Env = append(os.Environ(), "GOCOVERDIR="+dir)
	}
	return cmd
}

func toolCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, name, args...) //nolint:gosec // The test runs a Go tool with test arguments.
}
