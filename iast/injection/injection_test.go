// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package injection_test

import (
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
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
		info, ok := debug.ReadBuildInfo()
		if !ok {
			t.Fatal("missing build settings")
		}
		supported := probePlatformSupported(runtime.GOOS, runtime.GOARCH, info.Settings)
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

func probePlatformSupported(goos, goarch string, settings []debug.BuildSetting) bool {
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

func TestProbePlatformSupported(t *testing.T) {
	for _, tc := range []struct {
		name, goos, goarch string
		settings           []debug.BuildSetting
		want               bool
	}{
		{"supported", "linux", "amd64", nil, true},
		{"asan", "linux", "amd64", []debug.BuildSetting{{Key: "-asan", Value: "true"}}, false},
		{"msan", "linux", "arm64", []debug.BuildSetting{{Key: "-msan", Value: "true"}}, false},
		{"unsupported OS", "windows", "amd64", nil, false},
		{"unsupported architecture", "linux", "386", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := probePlatformSupported(tc.goos, tc.goarch, tc.settings); got != tc.want {
				t.Fatalf("supported = %t, want %t", got, tc.want)
			}
		})
	}
}
