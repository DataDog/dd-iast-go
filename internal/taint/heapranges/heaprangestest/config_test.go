// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestOffOnUnsupportedPlatforms(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("requires a woven build")
	}
	settings := buildSettings()
	t.Setenv("DD_IAST_ENABLED", "true")
	t.Setenv(heapranges.EnvVarTrackingEnabled, "true")
	t.Setenv(heapranges.EnvVarMemoryLimit, "2097152")
	t.Setenv("GOMAXPROCS", "2")
	output, err := exec.Command(initProgram(t), "platform").Output()
	if err != nil {
		t.Fatalf("init program: %v", err)
	}
	var got struct {
		Enabled      bool              `json:"enabled"`
		Gate         uint32            `json:"gate"`
		Reason       string            `json:"reason"`
		Settings     map[string]string `json:"settings"`
		Mapped       uint64            `json:"mapped"`
		PlatformHook bool              `json:"platform_hook"`
		PlatformOK   bool              `json:"platform_ok"`
		StatsHook    bool              `json:"stats_hook"`
		SetValid     bool              `json:"set_valid"`
	}
	if err := json.Unmarshal(output, &got); err != nil {
		t.Fatalf("init program output %q: %v", output, err)
	}
	if !reflect.DeepEqual(got.Settings, settings) {
		t.Fatalf("build settings = %v, want %v", got.Settings, settings)
	}
	if !got.PlatformHook || !got.StatsHook {
		t.Fatalf("missing runtime hooks: %+v", got)
	}
	sanitizerOK := settings["-asan"] != "true" && settings["-msan"] != "true"
	if got.PlatformOK != sanitizerOK {
		t.Fatalf("runtime platform check = %v, want %v", got.PlatformOK, sanitizerOK)
	}
	supported := (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") && sanitizerOK
	if supported {
		if !got.Enabled || got.Gate != 1 || got.Reason != "" || got.Mapped == 0 || !got.SetValid {
			t.Fatalf("supported platform: %+v", got)
		}
	} else if got.Enabled || got.Gate != 2 || got.Reason != "unsupported platform" || got.Mapped != 0 || got.SetValid {
		t.Fatalf("unsupported platform: %+v", got)
	}
}

func TestGateOnAfterProbe(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("requires a woven build")
	}
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("unsupported platform")
	}
	settings := buildSettings()
	if settings["-asan"] == "true" || settings["-msan"] == "true" {
		t.Skip("unsupported sanitizer")
	}
	program := initProgram(t)
	t.Setenv("DD_IAST_ENABLED", "true")
	t.Setenv(heapranges.EnvVarTrackingEnabled, "true")
	t.Setenv(heapranges.EnvVarMemoryLimit, "1048576")
	t.Setenv("GOMAXPROCS", "2")
	output, err := exec.Command(program).Output()
	if err != nil {
		t.Fatalf("init program: %v", err)
	}
	var got struct {
		Enabled     bool   `json:"enabled"`
		Gate        uint32 `json:"gate"`
		Reason      string `json:"reason"`
		GateCountOK bool   `json:"gate_count_ok"`
		LiveCount   uint32 `json:"live_count"`
	}
	if err := json.Unmarshal(output, &got); err != nil || !got.Enabled || got.Gate != 1 || got.Reason != "" || !got.GateCountOK || got.LiveCount != 1 {
		t.Fatalf("gate = %s: %v", output, err)
	}
}

func TestGateOffWhenProbeFails(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("requires a woven build")
	}
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("unsupported platform")
	}
	settings := buildSettings()
	if settings["-asan"] == "true" || settings["-msan"] == "true" {
		t.Skip("unsupported sanitizer")
	}
	t.Setenv("DD_IAST_ENABLED", "true")
	t.Setenv(heapranges.EnvVarTrackingEnabled, "true")
	t.Setenv(heapranges.EnvVarMemoryLimit, "1048576")
	t.Setenv("GOMAXPROCS", "2")
	cache := t.TempDir()
	for _, failure := range []string{"set", "may", "any", "ranges", "clear", "panic"} {
		t.Run(failure, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			toolPath, err := exec.CommandContext(ctx, "go", "tool", "-n", build.Tool()).Output()
			if err != nil {
				t.Fatalf("find build tool: %v", err)
			}
			program := filepath.Join(t.TempDir(), "initprog")
			args := []string{"go", "build"}
			for _, flag := range []string{"-race", "-asan", "-msan"} {
				if settings[flag] == "true" {
					args = append(args, flag)
				}
			}
			args = append(args, "-ldflags=-X=github.com/DataDog/dd-iast-go/internal/taint/heapranges.probeFailure="+failure, "-o", program, "./internal/initprog")
			cmd := exec.CommandContext(ctx, strings.TrimSpace(string(toolPath)), args...)
			cmd.Env = append(os.Environ(), "GOCACHE="+cache, "OTELC_WORK_DIR="+t.TempDir())
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("build init program: %v: %s", err, output)
			}
			output, err := exec.CommandContext(ctx, program, "platform").Output()
			if err != nil {
				t.Fatalf("init program: %v", err)
			}
			var got struct {
				Enabled     bool   `json:"enabled"`
				Gate        uint32 `json:"gate"`
				Reason      string `json:"reason"`
				GateCountOK bool   `json:"gate_count_ok"`
				LiveCount   uint32 `json:"live_count"`
				SetValid    bool   `json:"set_valid"`
			}
			if err := json.Unmarshal(output, &got); err != nil || got.Enabled || got.Gate != 2 || got.Reason != "probe: "+failure || !got.GateCountOK || got.LiveCount != 0 || got.SetValid {
				t.Fatalf("gate = %s: %v", output, err)
			}
		})
	}
}

func TestGateOffByConfig(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("requires a woven build")
	}
	program := initProgram(t)
	for _, tc := range []struct {
		name, iast, tracking, limit, reason string
		unsetTracking                       bool
	}{
		{"IAST disabled", "false", "true", "1048576", "IAST disabled", false},
		{"tracking disabled", "true", "false", "1048576", "taint tracking disabled", false},
		{"tracking unset", "true", "", "1048576", "taint tracking disabled", true},
		{"zero limit", "true", "true", "0", "memory limit is zero", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DD_IAST_ENABLED", tc.iast)
			t.Setenv(heapranges.EnvVarTrackingEnabled, tc.tracking)
			t.Setenv(heapranges.EnvVarMemoryLimit, tc.limit)
			if tc.unsetTracking {
				if err := os.Unsetenv(heapranges.EnvVarTrackingEnabled); err != nil {
					t.Fatal(err)
				}
			}
			output, err := exec.Command(program).Output()
			if err != nil {
				t.Fatalf("init program: %v", err)
			}
			var got struct {
				Enabled  bool              `json:"enabled"`
				Gate     uint32            `json:"gate"`
				Reason   string            `json:"reason"`
				Settings map[string]string `json:"settings"`
			}
			if err := json.Unmarshal(output, &got); err != nil {
				t.Fatalf("init program output %q: %v", output, err)
			}
			if !reflect.DeepEqual(got.Settings, buildSettings()) {
				t.Fatalf("build settings = %v, want %v", got.Settings, buildSettings())
			}
			if got.Enabled || got.Reason != tc.reason {
				t.Fatalf("gate = %+v, want off (%s)", got, tc.reason)
			}
		})
	}
}
