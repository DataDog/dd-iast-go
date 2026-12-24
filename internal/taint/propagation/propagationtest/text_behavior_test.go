// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/DataDog/dd-iast-go/internal/build"
)

var updateTextBehavior = flag.Bool("update-text-behavior", false, "write the strings and bytes behavior golden; the build must not be instrumented")

// textOutcome returns the result of a call, or the value of its panic.
func textOutcome(call func() string) (result string) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = fmt.Sprintf("panic: %v", recovered)
		}
	}()
	return call()
}

// textBehavior calls each hooked function of strings and bytes with each operand, and returns 1 line for each
// call: the function, the operands, the text that it gives (or its panic), and the number of calls of the
// mapping function.
func textBehavior(value string) string {
	operands := []string{value, "", "a clean text", "MiXeD Case ÉÀ ıſK", value + "\xff" + value, strings.Repeat(value, 3), "a-b--c---", "\xc3"}
	olds := []string{"", "-", "--", "a", "\n\x00", value, "none", "é"}
	news := []string{"", "+", value, "<new>"}
	counts := []int{-1, 0, 1, 2, 100}
	mappingCalls := 0
	mappings := []struct {
		name string
		call func(rune) rune
	}{
		{"identity", func(r rune) rune { return r }},
		{"upper", unicode.ToUpper},
		{"drop spaces", func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}},
		{"invalid rune", func(r rune) rune {
			if r == 'a' {
				return 0x110000
			}
			return r
		}},
		{"longer rune", func(r rune) rune {
			if r < unicode.MaxASCII {
				return '😀'
			}
			return 'x'
		}},
		{"panic at the third call", func(r rune) rune {
			if mappingCalls == 3 {
				panic("the callback panics")
			}
			return r + 1
		}},
	}
	var lines strings.Builder
	line := func(name string, operands []any, call func() string) {
		mappingCalls = 0
		text := textOutcome(call)
		fmt.Fprintf(&lines, "%s\t%q\t%q\t%d\n", name, operands, text, mappingCalls)
	}
	// both runs the call of strings and the call of bytes.
	both := func(name string, operands []any, text func() string, raw func() []byte) {
		line("strings."+name, operands, text)
		line("bytes."+name, operands, func() string { return string(raw()) })
	}
	for _, s := range operands {
		b := []byte(s)
		both("ToUpper", []any{s}, func() string { return strings.ToUpper(s) }, func() []byte { return bytes.ToUpper(b) })
		both("ToLower", []any{s}, func() string { return strings.ToLower(s) }, func() []byte { return bytes.ToLower(b) })
		//nolint:staticcheck // The table has the result of a deprecated function that applications still call.
		both("Title", []any{s}, func() string { return strings.Title(s) }, func() []byte { return bytes.Title(b) })
		for _, mapping := range mappings {
			counted := func(r rune) rune {
				mappingCalls++
				return mapping.call(r)
			}
			both("Map", []any{mapping.name, s}, func() string { return strings.Map(counted, s) }, func() []byte { return bytes.Map(counted, b) })
		}
		for _, count := range []int{-1, 0, 1, 3} {
			both("Repeat", []any{s, count}, func() string { return strings.Repeat(s, count) }, func() []byte { return bytes.Repeat(b, count) })
		}
		for _, sep := range []string{"", ",", value} {
			both("Join", []any{s, sep}, func() string { return strings.Join([]string{s, "", s}, sep) }, func() []byte { return bytes.Join([][]byte{b, nil, b}, []byte(sep)) })
			both("Join of 1", []any{s, sep}, func() string { return strings.Join([]string{s}, sep) }, func() []byte { return bytes.Join([][]byte{b}, []byte(sep)) })
		}
		for i, old := range olds {
			for j, replacement := range news {
				for k, count := range counts {
					// Each operand uses 1 combination in 3, to keep the table small.
					if (i+j+k)%3 != 0 {
						continue
					}
					both("Replace", []any{s, old, replacement, count},
						func() string { return strings.Replace(s, old, replacement, count) },
						func() []byte { return bytes.Replace(b, []byte(old), []byte(replacement), count) })
				}
				both("ReplaceAll", []any{s, old, replacement},
					func() string { return strings.ReplaceAll(s, old, replacement) },
					func() []byte { return bytes.ReplaceAll(b, []byte(old), []byte(replacement)) })
			}
		}
		for _, pairs := range [][]string{{"a", "b"}, {"a", "bb", "-", ""}, {"--", value}, {"a", "1", "é", "2", "\n\x00", "3"}, {"", "+"}} {
			replacer := strings.NewReplacer(pairs...)
			line("Replacer.Replace", []any{pairs, s}, func() string { return replacer.Replace(s) })
			line("Replacer.WriteString", []any{pairs, s}, func() string {
				var builder strings.Builder
				var buffer bytes.Buffer
				n, err := replacer.WriteString(&builder, s)
				m, _ := replacer.WriteString(&buffer, s)
				return fmt.Sprintf("%d %v %d %s %s", n, err, m, builder.String(), buffer.String())
			})
		}
		line("Builder", []any{s}, func() string {
			var builder strings.Builder
			n, err := builder.WriteString(s)
			m, _ := builder.Write(b)
			builder.Grow(len(s) + 100)
			_ = builder.WriteByte('|')
			_, _ = builder.WriteRune('é')
			_, _ = builder.WriteString(builder.String())
			return fmt.Sprintf("%d %v %d %d %s", n, err, m, builder.Len(), builder.String())
		})
		line("Buffer", []any{s}, func() string {
			var buffer bytes.Buffer
			n, err := buffer.Write(b)
			m, _ := buffer.WriteString(s)
			_ = buffer.WriteByte('|')
			start := string(buffer.Next(3))
			buffer.Grow(len(s) + 100)
			_, _ = buffer.Write(buffer.Bytes())
			read, _ := buffer.ReadFrom(strings.NewReader(s))
			size := buffer.Len()
			buffer.Truncate(size / 2)
			_, _ = buffer.WriteRune('é')
			half := buffer.String()
			buffer.Reset()
			_, _ = buffer.WriteString("end")
			return fmt.Sprintf("%d %v %d %s %d %d %s %s", n, err, m, start, read, size, half, buffer.String())
		})
		line("Buffer.Truncate out of range", []any{s}, func() string {
			buffer := bytes.NewBufferString(s)
			buffer.Truncate(len(s) + 1)
			return buffer.String()
		})
	}
	return lines.String()
}

// TestStringsAndBytesKeepBehavior compares the text that the hooked functions of strings and bytes give, their
// panics, and the number of times that they call a mapping function, with a table that a build with no
// instrumentation made. In an instrumented build the operands are tainted, so each wrapper does its range work.
func TestStringsAndBytesKeepBehavior(t *testing.T) {
	path := filepath.Join("testdata", "strings-bytes-behavior.golden")
	compare := func(got string) {
		t.Helper()
		want, err := os.ReadFile(path) //nolint:gosec // The path is a fixed test input.
		if err != nil {
			t.Fatal(err)
		}
		if lines := strings.Count(got, "\n"); lines < 1000 {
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
		got := textBehavior(text)
		if *updateTextBehavior {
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
	f, finish := textFixture(t)
	defer finish()
	if f.value != text || f.mask(strings.ToUpper(f.value)) != "AAAA..BBBBB" {
		t.Fatal("the operands are not tainted, or the wrappers are off")
	}
	compare(textBehavior(f.value))
}
