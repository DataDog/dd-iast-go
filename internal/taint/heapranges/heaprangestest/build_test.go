// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/testutil/nestedbuild"
)

// The slowest CI runner (macos-15-intel) needs more than 5 minutes for one
// nested build.
const nestedBuildTimeout = 15 * time.Minute

var (
	binaryDir string
	builds    sync.Map
)

type programBuild struct {
	once sync.Once
	path string
	err  error
}

func TestMain(m *testing.M) {
	var err error
	binaryDir, err = os.MkdirTemp("", "heapranges-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := m.Run()
	if err := os.RemoveAll(binaryDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}
	os.Exit(code)
}

func buildSettings() map[string]string {
	settings := map[string]string{}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			switch setting.Key {
			case "-race", "-asan", "-msan", "-gcflags":
				settings[setting.Key] = setting.Value
			}
		}
	}
	return settings
}

func executableName(name, goos string) string {
	if goos == "windows" {
		return name + ".exe"
	}
	return name
}

func initProgram(t *testing.T) string {
	t.Helper()
	return nestedProgram(t, "initprog", "")
}

func nestedProgram(t *testing.T, name, failure string) string {
	t.Helper()
	key := name + ":" + failure
	value, _ := builds.LoadOrStore(key, &programBuild{})
	entry := value.(*programBuild)
	entry.once.Do(func() {
		tool := build.Tool()
		output, err := toolCommand(context.Background(), "go", "tool", "-n", tool).CombinedOutput()
		if err != nil {
			entry.err = fmt.Errorf("find %s: %w: %s", tool, err, output)
			return
		}
		dir, err := os.MkdirTemp(binaryDir, "nested-")
		if err != nil {
			entry.err = err
			return
		}
		entry.path = filepath.Join(dir, executableName(name, runtime.GOOS))
		args := []string{"go", "build"}
		if name == "initprog" {
			if os.Getenv("DD_IAST_TEST_GOCOVERDIR") != "" {
				packages := os.Getenv("DD_IAST_TEST_COVER_PKGS")
				if packages == "" {
					entry.err = fmt.Errorf("DD_IAST_TEST_COVER_PKGS is required for subprocess coverage")
					return
				}
				args = append(args, "-cover", "-covermode=atomic", "-coverpkg="+packages+",github.com/DataDog/dd-iast-go/internal/taint/heapranges/heaprangestest/internal/initprog")
			}
		}
		if name == "initprog" || name == "lowerprog" {
			settings := buildSettings()
			for _, flag := range []string{"-race", "-asan", "-msan"} {
				if settings[flag] == "true" {
					args = append(args, flag)
				}
			}
			if flags := settings["-gcflags"]; flags != "" {
				args = append(args, "-gcflags="+flags)
			}
		}
		if failure != "" {
			args = append(args, "-ldflags=-X=github.com/DataDog/dd-iast-go/internal/taint/heapranges.probeFailure="+failure)
		}
		args = append(args, "-o", entry.path, "./internal/"+name)
		cmd := toolCommand(context.Background(), strings.TrimSpace(string(output)), args...)
		// All the builds share 1 cache: it is new for each test process, and each tool puts its rules in the cache key.
		cache := filepath.Join(binaryDir, "build-cache")
		if name == "initprog" && os.Getenv("DD_IAST_TEST_GOCOVERDIR") != "" {
			cache = filepath.Join(binaryDir, "build-cache-covered")
		}
		if err := os.MkdirAll(cache, 0o750); err != nil {
			entry.err = err
			return
		}
		cmd.Env = append(os.Environ(), "GOCACHE="+cache)
		if tool == build.ToolOtelc {
			work, err := os.MkdirTemp(dir, "otelc-")
			if err != nil {
				entry.err = err
				return
			}
			cmd.Env = append(cmd.Env, "OTELC_WORK_DIR="+work)
			if name == "codegenprog" {
				rules, err := filepath.Abs("../otelc.yml")
				if err != nil {
					entry.err = err
					return
				}
				cmd.Env = append(cmd.Env, "OTELC_RULES="+rules)
			}
		}
		output, err = nestedbuild.CombinedOutput(t, key, nestedBuildTimeout, cmd)
		if err != nil {
			entry.err = fmt.Errorf("%w: %s", err, output)
		}
	})
	if entry.err != nil {
		t.Fatal(entry.err)
	}
	return entry.path
}

func checkBuildSettings(output []byte, want map[string]string) error {
	var result struct {
		Settings map[string]string `json:"settings"`
	}
	if err := json.Unmarshal(output, &result); err != nil {
		return fmt.Errorf("parse init program settings: %w", err)
	}
	if !reflect.DeepEqual(result.Settings, want) {
		return fmt.Errorf("init program settings = %v, want %v", result.Settings, want)
	}
	return nil
}

func TestNestedCodegenBuild(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("requires a woven build")
	}
	program := nestedProgram(t, "codegenprog", "")
	if output, err := initCommand(context.Background(), program).CombinedOutput(); err != nil {
		t.Fatalf("run codegen program: %v: %s", err, output)
	}
}

func TestExecutableName(t *testing.T) {
	for _, tc := range []struct{ goos, want string }{{"windows", "initprog.exe"}, {"linux", "initprog"}} {
		if got := executableName("initprog", tc.goos); got != tc.want {
			t.Errorf("executableName(%q) = %q, want %q", tc.goos, got, tc.want)
		}
	}
}

func TestNestedBuildSettings(t *testing.T) {
	want := map[string]string{"-race": "true", "-gcflags": "all=-d=maymorestack=runtime.mayMoreStackMove"}
	if err := checkBuildSettings([]byte(`{"settings":{"-race":"true","-gcflags":"all=-d=maymorestack=runtime.mayMoreStackMove"}}`), want); err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{`{"settings":{"-race":"true"}}`, `{"settings":{}}`, `{}`, `invalid`} {
		if err := checkBuildSettings([]byte(output), want); err == nil {
			t.Fatalf("accepted settings %s", output)
		}
	}
}

func TestInitFailureReportsStderr(t *testing.T) {
	if os.Getenv("DD_IAST_INIT_FAILURE_HELPER") == "1" {
		fmt.Fprintln(os.Stderr, "init failure detail")
		os.Exit(1)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestInitFailureReportsStderr$") //nolint:gosec // The test runs its own binary with a fixed argument.
	cmd.Env = append(os.Environ(), "DD_IAST_INIT_FAILURE_HELPER=1")
	_, err := runInit(t, cmd)
	if err == nil || !strings.Contains(err.Error(), "init failure detail") {
		t.Fatalf("error = %v, want stderr detail", err)
	}
}

func runInit(t *testing.T, cmd *exec.Cmd) ([]byte, error) {
	t.Helper()
	output, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return output, fmt.Errorf("%w: %s", err, exitErr.Stderr)
		}
		return output, err
	}
	if err := checkBuildSettings(output, buildSettings()); err != nil {
		t.Fatal(err)
	}
	return output, nil
}
