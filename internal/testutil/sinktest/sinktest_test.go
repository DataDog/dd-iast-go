// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sinktest

import (
	"errors"
	"io/fs"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func TestTrackingSupported(t *testing.T) {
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
			if got := TrackingSupported(tc.goos, tc.goarch, tc.settings); got != tc.want {
				t.Fatalf("supported = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestGoldenPath(t *testing.T) {
	for version, want := range map[string]string{
		"go1.26.6":                      "go1.26.golden",
		"go1.27":                        "go1.27.golden",
		"go1.28rc1":                     "go1.28.golden",
		"devel go1.28-0123456789ab Tue": "go1.28.golden",
		"go1.27.5 X:nocoverageredesign": "go1.27.golden",
	} {
		got, err := GoldenPath(version)
		if err != nil || got != filepath.Join("testdata", want) {
			t.Errorf("GoldenPath(%q) = %q, %v, want %q", version, got, err, want)
		}
	}
	if _, err := GoldenPath("unknown"); err == nil {
		t.Error("a version with no Go minor has a golden path")
	}
}

func TestDriftFailsWithoutGoldenFile(t *testing.T) {
	t.Chdir(t.TempDir())
	names := []string{"*Cmd.Start"}
	if err := drift(false, "os/exec/exec.go", names); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a Go version with no golden file gave %v", err)
	}
	if err := drift(true, "os/exec/exec.go", names); err != nil {
		t.Fatal(err)
	}
	if err := drift(false, "os/exec/exec.go", names); err != nil {
		t.Fatal(err)
	}
	if err := drift(false, "os/exec/exec.go", []string{"*Cmd.Run"}); err == nil {
		t.Fatal("a changed function list matched the golden file")
	}
}
