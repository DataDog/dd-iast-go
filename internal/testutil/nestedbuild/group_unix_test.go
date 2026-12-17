// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build unix

package nestedbuild_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/testutil/nestedbuild"
)

// TestCombinedOutputStopsTheChildrenOfTheCommand runs a command whose child process keeps the output open, as
// the compiler does for the Go tool. The command and its child must end at the limit.
func TestCombinedOutputStopsTheChildrenOfTheCommand(t *testing.T) {
	privateLock(t)
	pidFile := filepath.Join(t.TempDir(), "pid")
	cmd := exec.Command("sh", "-c", "sleep 30 & echo $! > "+pidFile+"; wait") //nolint:gosec // The path is a test directory.
	start := time.Now()
	_, err := nestedbuild.CombinedOutput(t, "command with a child", time.Second, cmd)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v", err)
	}
	if elapsed > 15*time.Second {
		t.Errorf("the command ended %s after its start, with a limit of 1 s", elapsed.Round(time.Millisecond))
	}
	data, err := os.ReadFile(pidFile) //nolint:gosec // The path is a test directory.
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	// The child is a zombie for a short time after its end: signal 0 fails when the process is gone.
	deadline := time.Now().Add(5 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("the child process %d of the command still runs after the limit", pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
