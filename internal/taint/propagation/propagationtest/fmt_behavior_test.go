// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/build"
)

var updateFmtBehavior = flag.Bool("update-fmt-behavior", false, "write the fmt behavior golden; the build must not be instrumented")

// fmtBehavior formats each operand with each format, and returns 1 line for each: the format, the operand, the
// text that fmt gives, and the number of calls of the methods of the operand.
func fmtBehavior(value string) string {
	var formats []string
	for _, flags := range []string{"", "-", "+", "#", " ", "0", "-#", "+#", "# ", "-0", "+ "} {
		for _, width := range []string{"", "9", "17"} {
			for _, precision := range []string{"", ".0", ".3"} {
				formats = append(formats, "%"+flags+width+precision)
			}
		}
	}
	operands := []struct {
		name  string
		value any
		verbs string
	}{
		{"string", value, "svqxX"},
		{"bytes", []byte(value), "svqxXd"},
		{"String method", stringer{text: value}, "svqx"},
		{"Error method", failure{text: value}, "svq"},
		{"Formatter", writer{text: value}, "svd"},
		{"Formatter that panics", writer{text: value, panic: true}, "s"},
		{"integer", 42, "dvxq"},
		{"float", 3.25, "vf"},
		{"nil", nil, "sv"},
		{"strings", []string{value, "", value}, "svqx"},
	}
	var lines strings.Builder
	for _, operand := range operands {
		for _, verb := range operand.verbs {
			for i, format := range formats {
				// The other operands use 1 format in 6, to keep the table small.
				if operand.name != "string" && (i+int(verb))%6 != 0 {
					continue
				}
				methodCalls = 0
				text := fmt.Sprintf("<"+format+string(verb)+">", operand.value)
				fmt.Fprintf(&lines, "%s%c\t%s\t%q\t%d\n", format, verb, operand.name, text, methodCalls)
			}
		}
	}
	return lines.String()
}

// TestFmtKeepsBehavior compares the text that fmt gives, and the number of times that it calls the methods of
// its operands, with a table that a build with no instrumentation made. In an instrumented build the operands
// are tainted, so each wrapper does its range work.
func TestFmtKeepsBehavior(t *testing.T) {
	path := filepath.Join("testdata", "fmt-behavior.golden")
	compare := func(got string) {
		t.Helper()
		want, err := os.ReadFile(path) //nolint:gosec // The path is a fixed test input.
		if err != nil {
			t.Fatal(err)
		}
		if lines := strings.Count(got, "\n"); lines < 200 {
			t.Fatalf("the table has %d lines", lines)
		}
		wanted := strings.Split(string(want), "\n")
		for i, line := range strings.Split(got, "\n") {
			if i >= len(wanted) || line != wanted[i] {
				t.Fatalf("line %d: %s\nwant: %s", i+1, line, strings.Join(wanted[min(i, len(wanted)):min(i+1, len(wanted))], ""))
			}
		}
	}
	const text = "a\"é\n\x00😀z"
	if !build.Instrumented() {
		got := fmtBehavior(text)
		if *updateFmtBehavior {
			if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		compare(got)
		return
	}
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer finish()
	if f.value != text || f.mask(fmt.Sprintf("%x", f.value)) != repeat("A", 8)+"...."+repeat("B", 10) {
		t.Fatal("the operands are not tainted, or the wrappers are off")
	}
	compare(fmtBehavior(f.value))
}
