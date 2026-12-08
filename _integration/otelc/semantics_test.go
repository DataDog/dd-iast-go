// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/build"
)

func supportsHeapTracking(goos, goarch string, settings []debug.BuildSetting) bool {
	if (goos != "linux" && goos != "darwin") || (goarch != "amd64" && goarch != "arm64") {
		return false
	}
	for _, setting := range settings {
		if (setting.Key == "-asan" || setting.Key == "-msan") && setting.Value == "true" {
			return false
		}
	}
	return true
}

func TestSupportsHeapTracking(t *testing.T) {
	for _, test := range []struct {
		name, goos, goarch string
		settings           []debug.BuildSetting
		want               bool
	}{
		{"linux", "linux", "amd64", nil, true},
		{"darwin", "darwin", "arm64", nil, true},
		{"windows", "windows", "amd64", nil, false},
		{"386", "linux", "386", nil, false},
		{"asan", "linux", "amd64", []debug.BuildSetting{{Key: "-asan", Value: "true"}}, false},
		{"msan", "linux", "amd64", []debug.BuildSetting{{Key: "-msan", Value: "true"}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := supportsHeapTracking(test.goos, test.goarch, test.settings); got != test.want {
				t.Fatalf("got %v; want %v", got, test.want)
			}
		})
	}
}

func TestWeavingKeepsLanguageSemantics(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("requires a woven build")
	}
	dir := t.TempDir()
	buildProgram := func(name string, woven bool) string {
		t.Helper()
		path := filepath.Join(dir, name)
		args := []string{"build", "-o", path, "./cmd/semantics"}
		if woven {
			args = append([]string{"tool", build.Tool(), "go"}, args...)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", args...) //nolint:gosec // The test runs the Go tool on its own program.
		cmd.Env = append(os.Environ(), "GOCACHE="+filepath.Join(dir, name+"-cache"), "OTELC_WORK_DIR="+filepath.Join(dir, name+"-work"), "OTELC_BUILD_FLAGS=")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v: %s", name, err, output)
		}
		return path
	}
	plain := buildProgram("plain", false)
	woven := buildProgram("woven", true)
	run := func(path, enabled string) ([]byte, string) {
		t.Helper()
		cmd := exec.Command(path)
		cmd.Env = append(os.Environ(), "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED="+enabled, "DD_IAST_TAINT_MEMORY_LIMIT=67108864", "DD_TRACE_STARTUP_LOGS=false", "DD_INSTRUMENTATION_TELEMETRY_ENABLED=false", "GOMAXPROCS=2")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		output, err := cmd.Output()
		if err != nil {
			t.Fatalf("run %s (%s): %v: %s", path, enabled, err, stderr.String())
		}
		return output, stderr.String()
	}
	want, _ := run(plain, "true")
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("build settings unavailable")
	}
	trackingSupported := supportsHeapTracking(runtime.GOOS, runtime.GOARCH, info.Settings)
	for _, enabled := range []string{"false", "true"} {
		got, stderr := run(woven, enabled)
		if !bytes.Equal(got, want) {
			t.Errorf("tracking %s:\n%s\nwant:\n%s", enabled, got, want)
		}
		if enabled == "true" && trackingSupported && !strings.Contains(stderr, "semantics: tainted") {
			t.Errorf("tracking positive control missing: %s", stderr)
		}
	}
}
