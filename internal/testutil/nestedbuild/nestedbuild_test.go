// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package nestedbuild_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/testutil/nestedbuild"
)

// privateLock gives the test a lock file of its own, in a new temporary directory. With the lock of the
// machine, a test waits for the nested builds of the other test packages.
func privateLock(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, dir)
	}
}

func TestRunKeepsBuildsApart(t *testing.T) {
	privateLock(t)
	var running, overlaps atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			err := nestedbuild.Run(t, "apart", time.Minute, func(context.Context) error {
				if running.Add(1) != 1 {
					overlaps.Add(1)
				}
				time.Sleep(5 * time.Millisecond)
				running.Add(-1)
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := overlaps.Load(); n != 0 {
		t.Fatalf("%d builds ran at the same time as another one", n)
	}
}

func TestRunReportsTheTimes(t *testing.T) {
	privateLock(t)
	failure := errors.New("the build failed")
	err := nestedbuild.Run(t, "failure", time.Minute, func(context.Context) error { return failure })
	if !errors.Is(err, failure) || !strings.Contains(err.Error(), "build time") || !strings.Contains(err.Error(), "wait of") {
		t.Fatalf("error %v", err)
	}
}

func TestRunEndsTheBuildAtItsLimit(t *testing.T) {
	privateLock(t)
	err := nestedbuild.Run(t, "limit", 10*time.Millisecond, func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Second):
			return nil
		}
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v", err)
	}
}

func TestCombinedOutputRunsTheCommand(t *testing.T) {
	privateLock(t)
	output, err := nestedbuild.CombinedOutput(t, "command", time.Minute, exec.Command(os.Args[0], "-test.run=^$")) //nolint:gosec // The test runs its own binary.
	if err != nil || !strings.Contains(string(output), "PASS") {
		t.Fatalf("output %q, error %v", output, err)
	}
}

func TestCombinedOutputStopsTheCommandAtItsLimit(t *testing.T) {
	privateLock(t)
	const childEnv = "NESTEDBUILD_TEST_SLEEP"
	if os.Getenv(childEnv) != "" {
		time.Sleep(time.Minute)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCombinedOutputStopsTheCommandAtItsLimit$") //nolint:gosec // The test runs its own binary.
	cmd.Env = append(os.Environ(), childEnv+"=1")
	start := time.Now()
	_, err := nestedbuild.CombinedOutput(t, "slow command", 200*time.Millisecond, cmd)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 30*time.Second {
		t.Fatalf("error %v after %s", err, time.Since(start))
	}
}

// startGOMAXPROCS is the GOMAXPROCS variable of this test process, read before a test changes it.
var startGOMAXPROCS, hadGOMAXPROCS = os.LookupEnv("GOMAXPROCS")

// TestCombinedOutputKeepsTheGOMAXPROCSOfTheProcessStart sets GOMAXPROCS as a test does for the programs that
// it runs. The command must get the variable that this process had at its start, with an inherited
// environment and with an environment that was made after the change.
func TestCombinedOutputKeepsTheGOMAXPROCSOfTheProcessStart(t *testing.T) {
	const childEnv = "NESTEDBUILD_TEST_GOMAXPROCS_CHILD"
	report := func(value string, set bool) string {
		return fmt.Sprintf("child GOMAXPROCS: set=%t value=%q", set, value)
	}
	if os.Getenv(childEnv) != "" {
		value, set := os.LookupEnv("GOMAXPROCS")
		fmt.Println(report(value, set))
		return
	}
	privateLock(t)
	changed := "1"
	if startGOMAXPROCS == changed {
		changed = "2"
	}
	t.Setenv("GOMAXPROCS", changed)
	t.Setenv(childEnv, "1")
	want := report(startGOMAXPROCS, hadGOMAXPROCS)
	for name, env := range map[string][]string{"inherited environment": nil, "environment made by the test": os.Environ()} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCombinedOutputKeepsTheGOMAXPROCSOfTheProcessStart$") //nolint:gosec // The test runs its own binary.
		cmd.Env = env
		output, err := nestedbuild.CombinedOutput(t, "command after a GOMAXPROCS change", time.Minute, cmd)
		if err != nil || !strings.Contains(string(output), want) {
			t.Errorf("%s: want %q in the output %q, error %v", name, want, output, err)
		}
	}
}

// TestRunInsideABuildDoesNotWait runs this test again in a child process, from a build that holds the lock:
// the build of the child must not wait for the lock of its parent.
func TestRunInsideABuildDoesNotWait(t *testing.T) {
	privateLock(t)
	const childEnv = "NESTEDBUILD_TEST_CHILD"
	if os.Getenv(childEnv) != "" {
		if err := nestedbuild.Run(t, "inner", time.Minute, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
		return
	}
	err := nestedbuild.Run(t, "outer", time.Minute, func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRunInsideABuildDoesNotWait$") //nolint:gosec // The test runs its own binary.
		cmd.Env = append(os.Environ(), childEnv+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, output)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestCombinedOutputInsideABuildDoesNotWait is the same check for a command whose environment was made before
// the lock was taken.
func TestCombinedOutputInsideABuildDoesNotWait(t *testing.T) {
	privateLock(t)
	const childEnv = "NESTEDBUILD_TEST_COMMAND_CHILD"
	if os.Getenv(childEnv) != "" {
		if err := nestedbuild.Run(t, "inner", time.Minute, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCombinedOutputInsideABuildDoesNotWait$") //nolint:gosec // The test runs its own binary.
	cmd.Env = append(os.Environ(), childEnv+"=1")
	if output, err := nestedbuild.CombinedOutput(t, "outer command", 20*time.Second, cmd); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
}
