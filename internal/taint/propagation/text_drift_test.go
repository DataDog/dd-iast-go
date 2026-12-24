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

// checkDrift compares the hashes of standard library functions with the golden of the Go minor.
func checkDrift(t *testing.T, pkg string, hashes func(goroot string) string) {
	t.Helper()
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
	got := hashes(strings.TrimSpace(string(root)))
	path := filepath.Join("testdata", pkg+"-"+minor+".golden")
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
		t.Errorf("a function that the %s wrappers rely on changed for %s:\n%s\nwant:\n%s", pkg, minor, got, want)
	}
}

// TestStringsDrift fails when a function that the strings wrappers hook, or one whose behavior they rely on,
// changes.
func TestStringsDrift(t *testing.T) {
	checkDrift(t, "strings", func(goroot string) string {
		return functionHashes(t, goroot, "strings",
			"Builder.Write", "Builder.WriteString", "Builder.grow", "ToUpper", "ToLower", "Map", "Replacer.Replace", "Replacer.WriteString",
			// These functions have no hook: they build their result with the hooked methods of a Builder.
			"Builder.Grow", "Builder.String", "Join", "Repeat", "Replace", "ReplaceAll",
			// The hook of a Replacer relies on a result that is the input itself when nothing changes.
			"genericReplacer.Replace", "singleStringReplacer.Replace", "byteReplacer.Replace", "byteStringReplacer.Replace")
	})
}

// TestBytesDrift fails when a function that the bytes wrappers hook, or one whose behavior they rely on,
// changes.
func TestBytesDrift(t *testing.T) {
	checkDrift(t, "bytes", func(goroot string) string {
		return functionHashes(t, goroot, "bytes",
			"Buffer.Write", "Buffer.WriteString", "Buffer.ReadFrom", "Buffer.grow", "Buffer.Reset", "Buffer.Truncate",
			"Join", "Repeat", "Replace", "ToUpper", "ToLower", "Map",
			// The hooks rely on where these functions put the bytes of a Buffer.
			"Buffer.tryGrowByReslice", "Buffer.WriteByte", "Buffer.WriteRune", "growSlice", "ReplaceAll")
	})
}
