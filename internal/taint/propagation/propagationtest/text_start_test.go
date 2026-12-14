// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bytes"
	"strings"
	"testing"
	"unicode"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// textStartFailures lists, for each package, the name of its wrappers in the log, the structure that its layout
// check reads, and the hooks that its self-test checks.
var textStartFailures = []struct {
	pkg, structure string
	hooks          []string
}{
	{"strings", "strings.Builder", []string{"(*Builder).WriteString", "(*Builder).Write", "(*Builder).grow", "ToUpper", "ToLower", "Map", "(*Replacer).Replace", "(*Replacer).WriteString"}},
	{"bytes", "bytes.Buffer", []string{"(*Buffer).Write", "(*Buffer).WriteString", "(*Buffer).grow", "(*Buffer).Truncate", "(*Buffer).Reset", "(*Buffer).ReadFrom",
		"Join", "Repeat", "Replace", "ToUpper", "ToLower", "Map"}},
}

// TestStringsAndBytesStartChecks checks that a failed start check turns the wrappers of 1 package off with 1 log
// line and 1 count, that the functions of the package then give the same text with no range, and that the
// wrappers work again after a start with no failure.
func TestStringsAndBytesStartChecks(t *testing.T) {
	logged := func(pkg, structure, failure string) string {
		switch failure {
		case "layout":
			return pkg + " taint propagation disabled: the fields of " + structure + " changed"
		case "minor":
			return pkg + " taint propagation disabled: unsupported Go version go1.25.0"
		}
		return pkg + " taint propagation disabled: self-test: the hook of " + failure + " does not work"
	}
	if !runChild(t) {
		for _, start := range textStartFailures {
			for _, failure := range append([]string{"layout", "minor"}, start.hooks...) {
				if line := logged(start.pkg, start.structure, failure); strings.Count(childOutput, line) != 1 {
					t.Errorf("the child logged %q %d times:\n%s", line, strings.Count(childOutput, line), childOutput)
				}
			}
		}
		return
	}
	f, finish := textFixture(t)
	defer finish()
	// Each function gives a tainted text when its wrappers are on.
	calls := map[string][]func() string{
		"strings": {
			func() string { return strings.Join([]string{f.first, f.last}, "-") },
			func() string { return strings.ToUpper(f.value) },
			func() string { return strings.Map(unicode.ToUpper, f.value) },
			func() string { return strings.NewReplacer("a", "bb").Replace(f.value) },
		},
		"bytes": {
			func() string { return bytesText(bytes.Join([][]byte{[]byte(f.first), []byte(f.last)}, []byte("-"))) },
			func() string { return bytesText(bytes.ToUpper([]byte(f.value))) },
			func() string { return bytesText(bytes.ReplaceAll([]byte(f.value), []byte("a"), []byte("bb"))) },
			func() string {
				var b bytes.Buffer
				b.WriteString(f.value)
				return bytesText(b.Bytes())
			},
		},
	}
	for _, start := range textStartFailures {
		ready, restart := knobs.StringsReady, knobs.RestartStrings
		if start.pkg == "bytes" {
			ready, restart = knobs.BytesReady, knobs.RestartBytes
		}
		var texts []string
		for i, call := range calls[start.pkg] {
			text := call()
			if len(stringRanges(text)) == 0 {
				t.Fatalf("%s: the call %d gives no range before the check", start.pkg, i)
			}
			texts = append(texts, text)
		}
		for _, failure := range append([]string{"layout", "minor"}, start.hooks...) {
			failures := telemetry.HeapTaintProbeFailures.Load()
			restart(failure)
			if ready() || telemetry.HeapTaintProbeFailures.Load() != failures+1 {
				t.Fatalf("%s, %s: ready %v, %d failures counted", start.pkg, failure, ready(), telemetry.HeapTaintProbeFailures.Load()-failures)
			}
			for i, call := range calls[start.pkg] {
				if got := call(); got != texts[i] || len(stringRanges(got)) != 0 {
					t.Errorf("%s, %s: the call %d gives %q with the ranges %+v, want %q with no range", start.pkg, failure, i, got, stringRanges(got), texts[i])
				}
			}
		}
		restart("")
		if !ready() {
			t.Fatalf("%s: the wrappers are off after a start with no failure", start.pkg)
		}
		for i, call := range calls[start.pkg] {
			if got := call(); got != texts[i] || len(stringRanges(got)) == 0 {
				t.Errorf("%s: after a start with no failure, the call %d gives %q with no range", start.pkg, i, got)
			}
		}
	}
}

// TestStringsAndBytesTelemetry checks the 2 propagation counts of the telemetry: the number of hooked functions
// of the build, and the number of calls of these functions in the requests that are analyzed.
func TestStringsAndBytesTelemetry(t *testing.T) {
	// The build hooks 6 functions of fmt, 8 of strings and 12 of bytes.
	const hookedFunctions = 6 + 8 + 12
	value := "tainted"
	var builder strings.Builder
	var buffer bytes.Buffer
	replacer := strings.NewReplacer("none", "other")
	// Each step gives the number of calls of hooked functions that it makes. The functions that only make room
	// in a buffer have no count.
	steps := []struct {
		name  string
		call  func()
		calls uint64
	}{
		{"Builder.WriteString", func() { builder.WriteString(value) }, 1},
		{"Builder.Write", func() { builder.Write([]byte(value)) }, 1},
		{"Builder.WriteByte and Grow", func() { builder.WriteByte('x'); builder.Grow(4096) }, 0},
		// The function writes its 2 elements and 1 separator to a builder.
		{"strings.Join", func() { _ = strings.Join([]string{value, value}, "-") }, 3},
		{"strings.ToUpper", func() { _ = strings.ToUpper(value) }, 1},
		// For a text that is not ASCII, the function calls strings.Map, which writes the unchanged start.
		{"strings.ToUpper through Map", func() { _ = strings.ToUpper(value + "é") }, 3},
		{"strings.ToLower", func() { _ = strings.ToLower(value) }, 1},
		{"strings.Map", func() { _ = strings.Map(func(r rune) rune { return r }, value) }, 1},
		// A call has its count before the original function runs: a mapping function that panics does not lose it.
		{"strings.Map with a panic", func() {
			defer func() { _ = recover() }()
			_ = strings.Map(func(rune) rune { panic("the callback panics") }, value)
		}, 1},
		{"bytes.Map with a panic", func() {
			defer func() { _ = recover() }()
			_ = bytes.Map(func(rune) rune { panic("the callback panics") }, []byte(value))
		}, 1},
		{"Buffer.Truncate out of range", func() {
			defer func() { _ = recover() }()
			buffer.Truncate(-1)
		}, 1},
		{"Replacer.Replace", func() { _ = replacer.Replace(value) }, 1},
		{"Replacer.WriteString", func() { _, _ = replacer.WriteString(&builder, value) }, 2},
		{"Buffer.Write", func() { buffer.Write([]byte(value)) }, 1},
		{"Buffer.WriteString", func() { buffer.WriteString(value) }, 1},
		{"Buffer.WriteByte and Grow", func() { buffer.WriteByte('x'); buffer.Grow(4096) }, 0},
		{"Buffer.Truncate", func() { buffer.Truncate(3) }, 1},
		// The buffer drops all its bytes through its Reset method, which has its own count.
		{"Buffer.Truncate to 0", func() { buffer.Truncate(0) }, 2},
		{"Buffer.Reset", func() { buffer.Reset() }, 1},
		{"Buffer.ReadFrom", func() { _, _ = buffer.ReadFrom(&plainReader{text: value, size: 4}) }, 1},
		{"bytes.Join", func() { _ = bytes.Join([][]byte{[]byte(value), []byte(value)}, nil) }, 1},
		{"bytes.Repeat", func() { _ = bytes.Repeat([]byte(value), 2) }, 1},
		{"bytes.Replace", func() { _ = bytes.Replace([]byte(value), []byte("t"), []byte("d"), 1) }, 1},
		// bytes.ReplaceAll calls bytes.Replace.
		{"bytes.ReplaceAll", func() { _ = bytes.ReplaceAll([]byte(value), []byte("t"), []byte("d")) }, 1},
		{"bytes.ToUpper", func() { _ = bytes.ToUpper([]byte(value)) }, 1},
		// For a text that is not ASCII, the function calls bytes.Map.
		{"bytes.ToLower through Map", func() { _ = bytes.ToLower([]byte(value + "É")) }, 2},
		{"bytes.Map", func() { _ = bytes.Map(func(r rune) rune { return r }, []byte(value)) }, 1},
	}
	if !runChild(t) {
		// Taint tracking is off in this process: the build still has its hooks, and no call is counted.
		mock := mocktracer.Start()
		defer mock.Stop()
		executed := telemetry.ExecutedPropagation.Load()
		for _, step := range steps {
			step.call()
		}
		if got := telemetry.ExecutedPropagation.Load() - executed; got != 0 || telemetry.InstrumentedPropagation.Load() != hookedFunctions {
			t.Fatalf("taint tracking off: %d calls counted, %d hooked functions", got, telemetry.InstrumentedPropagation.Load())
		}
		return
	}
	f, finish := textFixture(t)
	defer finish()
	tainted, _ := sourceValue(f.ctx, t, "c", value)
	value = tainted
	if got := telemetry.InstrumentedPropagation.Load(); got != hookedFunctions {
		t.Fatalf("%d hooked functions, want %d", got, hookedFunctions)
	}
	executed := telemetry.ExecutedPropagation.Load()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, step := range steps {
			step.call()
		}
	}()
	<-done
	if got := telemetry.ExecutedPropagation.Load() - executed; got != 0 {
		t.Fatalf("a goroutine with no request: %d calls counted", got)
	}
	builder.Reset()
	buffer.Reset()
	for _, input := range []string{tainted, "clean"} {
		value = input
		for _, step := range steps {
			executed = telemetry.ExecutedPropagation.Load()
			step.call()
			if got := telemetry.ExecutedPropagation.Load() - executed; got != step.calls {
				t.Errorf("%s of %s: %d calls counted, want %d", step.name, f.mask(input), got, step.calls)
			}
		}
	}
}
