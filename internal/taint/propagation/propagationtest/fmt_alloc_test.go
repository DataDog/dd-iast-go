// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

var updateFmtAllocations = flag.Bool("update-fmt-allocations", false, "write the allocation goldens of fmt, strings and bytes; the build must not be instrumented")

var (
	allocationText  = strings.Repeat("value ", 8)
	allocationBytes = []byte(allocationText)
	errAllocation   = errors.New("failed")
	allocationSink  int
)

// fmtAllocations returns 1 line for each call shape of fmt, with the number of heap allocations of 1 call.
func fmtAllocations() string {
	shapes := []struct {
		name string
		call func() int
	}{
		{"string", func() int { return len(fmt.Sprintf("<%s>", allocationText)) }},
		{"string and number", func() int { return len(fmt.Sprintf("id=%s n=%d", allocationText, len(allocationText))) }},
		{"width and precision", func() int { return len(fmt.Sprintf("%60s|%-60.5s|", allocationText, allocationText)) }},
		{"quoted", func() int { return len(fmt.Sprintf("%q", allocationText)) }},
		{"hexadecimal", func() int { return len(fmt.Sprintf("%x|% X", allocationText, allocationBytes)) }},
		{"byte slice", func() int { return len(fmt.Sprintf("<%s>", allocationBytes)) }},
		{"String method", func() int { return len(fmt.Sprintf("%v", stringer{text: allocationText})) }},
		{"Formatter", func() int { return len(fmt.Sprintf("%v", writer{text: allocationText})) }},
		{"Sprint", func() int { return len(fmt.Sprint(allocationText, 7, allocationText)) }},
		{"Sprintln", func() int { return len(fmt.Sprintln(allocationText, 7)) }},
		{"Errorf", func() int { return len(fmt.Errorf("%s: %w", allocationText, errAllocation).Error()) }},
		{"Fprintf", func() int {
			n, _ := fmt.Fprintf(io.Discard, "%s|%q|%x", allocationText, allocationText, allocationText)
			return n
		}},
	}
	var lines strings.Builder
	for _, shape := range shapes {
		allocations := testing.AllocsPerRun(200, func() { allocationSink += shape.call() })
		fmt.Fprintf(&lines, "%s\t%v\n", shape.name, allocations)
	}
	return lines.String()
}

// TestTextWrappersAllocateLikeUnwoven compares the heap allocations of fmt, strings and bytes, with taint
// tracking off, with the numbers of a build with no instrumentation. A hook that makes a value escape adds an
// allocation to each call.
func TestTextWrappersAllocateLikeUnwoven(t *testing.T) {
	compareAllocations(t, "fmt", fmtAllocations, *updateFmtAllocations)
	compareAllocations(t, "strings-bytes", textAllocations, *updateFmtAllocations)
}

// compareAllocations compares the allocation lines of 1 group of call shapes with its golden for the Go minor.
func compareAllocations(t *testing.T, group string, measure func() string, update bool) {
	t.Helper()
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if (setting.Key == "-race" || setting.Key == "-asan" || setting.Key == "-msan") && setting.Value == "true" {
				t.Skip("a sanitizer changes the allocations")
			}
		}
	}
	minor := ""
	for _, candidate := range []string{"go1.26", "go1.27"} {
		if strings.HasPrefix(runtime.Version(), candidate) {
			minor = candidate
		}
	}
	if minor == "" {
		t.Skipf("no allocation numbers for %s", runtime.Version())
	}
	if heapranges.Enabled() {
		t.Fatal("taint tracking is on")
	}
	path := filepath.Join("testdata", group+"-allocations-"+minor+".golden")
	got := measure()
	if update {
		if build.Instrumented() {
			t.Fatal("the golden must come from a build with no instrumentation")
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // The path is derived from a fixed Go version list.
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("allocations for each call:\n%swant:\n%s", got, want)
	}
}
