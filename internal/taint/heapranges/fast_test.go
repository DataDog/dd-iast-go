// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestFastCheckUnwoven(t *testing.T) {
	var value [32]byte
	if MayHaveTaint(addr(&value[0]), uintptr(len(value))) || Any(addr(&value[0]), uintptr(len(value))) || len(Ranges(addr(&value[0]), uintptr(len(value)), nil)) != 0 {
		t.Fatal("unwoven check reported taint")
	}
}

func TestFastCheckDoesNotEscape(t *testing.T) {
	output, err := testCommand("go", "build", "-gcflags=-m", "-o", filepath.Join(t.TempDir(), "escape"), "./testdata/escape").CombinedOutput()
	if err != nil {
		t.Fatalf("build escape test: %v\n%s", err, output)
	}
	text := string(output)
	if !strings.Contains(text, "moved to heap: control") || strings.Contains(text, "moved to heap: target") || strings.Contains(text, "moved to heap: ranges") || strings.Contains(text, "moved to heap: in") || strings.Contains(text, "moved to heap: segs") {
		t.Fatalf("escape analysis output:\n%s", text)
	}
}
