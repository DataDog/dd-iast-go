// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestReadersDrift fails when a function that the reader wrappers hook, or one whose behavior they rely on,
// changes. The wrappers find the source of each copy from how these functions move the read position of their
// reader.
func TestReadersDrift(t *testing.T) {
	if !supportedMinor() {
		t.Skipf("unsupported Go version %s", runtimeVersion())
	}
	minor := ""
	for _, candidate := range supportedMinors {
		if strings.HasPrefix(runtimeVersion(), candidate) {
			minor = candidate
		}
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	goroot := strings.TrimSpace(string(root))
	got := functionHashes(t, goroot, "bufio",
		"Reader.fill", "Reader.Read", "Reader.ReadBytes",
		// These have no hook. ReadBytes gets its last part from ReadSlice through collectFragments, and a reader
		// that is reset must have an empty buffer: the first read then clears the ranges of the buffer.
		"Reader.ReadSlice", "Reader.collectFragments", "Reader.reset") +
		functionHashes(t, goroot, "bytes", "Reader.Read", "Reader.ReadAt") +
		functionHashes(t, goroot, "strings", "Reader.Read", "Reader.ReadAt")
	path := filepath.Join("testdata", "readers-"+minor+".golden")
	if *updateDriftGoldens {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // The path is derived from a fixed Go version list.
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("a function of bufio, bytes or strings changed for %s:\n%s\nwant:\n%s", minor, got, want)
	}
}
