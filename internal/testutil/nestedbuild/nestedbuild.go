// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package nestedbuild lets only 1 test of the machine at a time run a build of
// its own. A test that builds a program with a build tool compiles the tracer
// and the standard library again, in an empty build cache. "go test ./..." runs
// the test packages in parallel: when several of them build at the same time on
// a machine with few CPUs, 1 build can need more than its time limit. It is for
// tests only.
package nestedbuild

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockName is the name of the lock file in the temporary directory of the
// machine. All the test processes of the machine use the same file.
const lockName = "dd-iast-go-nested-build.lock"

// outputWait is the longest wait for the output of a command after the
// command ended or was stopped.
const outputWait = 10 * time.Second

// heldEnv is set while this process holds the lock. A build that runs tests
// (a nested "go test") gives it to these tests, which must not wait for the
// lock of their parent.
const heldEnv = "DD_IAST_NESTED_BUILD_LOCK_HELD"

// Run takes the build lock of the machine, then calls build with a context
// that ends after limit. The limit starts when the lock is taken: the wait for
// the lock has no limit of its own, because it is the build time of other
// tests, and the time limit of the test run already bounds it. Run logs the
// time of the build, and an error of build gets the 2 times in its message.
func Run(tb testing.TB, name string, limit time.Duration, build func(ctx context.Context) error) error {
	tb.Helper()
	asked := time.Now()
	inProcess.Lock()
	defer inProcess.Unlock()
	return run(tb, name, limit, asked, build)
}

// run is Run after the builds of this process are kept apart.
func run(tb testing.TB, name string, limit time.Duration, asked time.Time, build func(ctx context.Context) error) (err error) {
	tb.Helper()
	release, err := acquire()
	if err != nil {
		return fmt.Errorf("nested build %s: %w", name, err)
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	// The deferred calls also run when build stops the test.
	defer func() {
		cancel()
		ended := time.Now()
		release()
		waited, took := started.Sub(asked).Round(time.Millisecond), ended.Sub(started).Round(time.Millisecond)
		const clock = "15:04:05.000"
		tb.Logf("nested build %s: from %s to %s (%s), after a wait of %s for the build lock", name, started.Format(clock), ended.Format(clock), took, waited)
		if err != nil {
			err = fmt.Errorf("nested build %s (build time %s of a limit of %s, after a wait of %s for the build lock): %w", name, took, limit, waited, err)
		}
	}()
	return build(ctx)
}

// CombinedOutput is Run for 1 command that is not started: it runs the
// command and returns its output. It stops the command at the limit.
func CombinedOutput(tb testing.TB, name string, limit time.Duration, cmd *exec.Cmd) ([]byte, error) {
	tb.Helper()
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	// A build tool starts the compiler and other tools as child processes. They get the output of the
	// command, and the wait for the command ends only when the last of them closes it. So the limit must stop
	// the whole group, and the wait for the output must have a bound.
	ownGroup(cmd)
	cmd.WaitDelay = outputWait
	err := Run(tb, name, limit, func(ctx context.Context) error {
		// The environment of the command was made before the lock was taken.
		cmd.Env = append(buildEnv(cmd.Env), heldEnv+"=1")
		if err := cmd.Start(); err != nil {
			return err
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			killGroup(cmd)
			return errors.Join(ctx.Err(), <-done)
		}
	})
	return output.Bytes(), err
}

// startGOMAXPROCS is the GOMAXPROCS variable that this process got when it
// started, before a test changed it.
var startGOMAXPROCS, hadGOMAXPROCS = os.LookupEnv("GOMAXPROCS")

// buildEnv returns the environment of a build, with the GOMAXPROCS variable
// that this process got at its start. A test sets GOMAXPROCS for the programs
// that it runs. A build that inherits this value compiles on that number of
// CPUs: with GOMAXPROCS=1, it needs 3 times the time of a build on 4 CPUs.
func buildEnv(env []string) []string {
	if env == nil {
		env = os.Environ()
	}
	env = slices.DeleteFunc(slices.Clone(env), func(entry string) bool { return strings.HasPrefix(entry, "GOMAXPROCS=") })
	if hadGOMAXPROCS {
		env = append(env, "GOMAXPROCS="+startGOMAXPROCS)
	}
	return env
}

// heldByParent tells that a parent process holds the lock for the build that
// started this process.
var heldByParent = os.Getenv(heldEnv) != ""

// inProcess keeps the builds of this process apart. The file lock keeps the
// processes apart.
var inProcess sync.Mutex

// acquire takes the file lock and returns the function that releases it.
func acquire() (release func(), err error) {
	if heldByParent {
		return func() {}, nil
	}
	file, err := os.OpenFile(filepath.Join(os.TempDir(), lockName), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open the build lock: %w", err)
	}
	if err := lock(file); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("take the build lock: %w", err)
	}
	if err := os.Setenv(heldEnv, "1"); err != nil {
		_ = unlock(file)
		_ = file.Close()
		return nil, err
	}
	return func() {
		_ = os.Unsetenv(heldEnv)
		_ = unlock(file)
		_ = file.Close()
	}, nil
}
