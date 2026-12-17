// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"net/url"
	"strings"
	"testing"
)

// everyByte has each byte value 2 times, so that each byte also comes after itself.
func everyByte() string {
	var text strings.Builder
	for b := range 256 {
		text.WriteByte(byte(b))
		text.WriteByte(byte(b))
	}
	return text.String()
}

func TestUnescapedSegmentsFollowTheOutput(t *testing.T) {
	for name, unescape := range map[string]func(string) (string, error){"query": url.QueryUnescape, "path": url.PathUnescape} {
		transform := func(part string) string {
			got, err := unescape(part)
			if err != nil {
				t.Errorf("%s: %q is not a part of an escaped text: %v", name, part, err)
			}
			return got
		}
		for _, input := range []string{"a%20b+c%41", "%25%2B+", url.QueryEscape(everyByte()), url.PathEscape(everyByte()), "plain+text"} {
			want, err := unescape(input)
			if err != nil {
				t.Fatalf("%s: %q: %v", name, input, err)
			}
			checkSegments(t, name, input, want, func(m *mapping) bool { return mapUnescaped(m, input) }, transform)
		}
	}
}

func TestEscapedSegmentsFollowTheOutput(t *testing.T) {
	text := everyByte()
	location := url.URL{Path: text, Fragment: text}
	for name, escape := range map[string]func(string) string{"query": url.QueryEscape, "path segment": url.PathEscape} {
		for _, input := range []string{text, "a b/é%+", " ", "%41%", "+ +"} {
			checkSegments(t, name, input, escape(input), func(m *mapping) bool { return mapEscaped(m, input, escape(input)) }, escape)
		}
	}
	// The escaped byte set of a path and of a fragment is not the set of a path segment: the scan reads the
	// form of each byte in the output.
	for name, output := range map[string]string{"path": location.EscapedPath(), "fragment": location.EscapedFragment()} {
		calls := record(t)
		var m mapping
		startMapping(t, &m, []byte(output), text)
		complete := mapEscaped(&m, text, output)
		m.finish(complete)
		if !complete || m.failed {
			t.Fatalf("%s: complete: %v, failed: %v", name, complete, m.failed)
		}
		at := 0
		for i, origin := range origins(t, *calls, len(output)) {
			if i > 0 && origin != at && origin == at+1 {
				at++
			}
			if origin != at {
				t.Fatalf("%s: output byte %d has the origin %d, want %d", name, i, origin, at)
			}
		}
		if at != len(text)-1 {
			t.Fatalf("%s: the segments end at input byte %d", name, at)
		}
	}
}

func TestURLScansStopAtTheBudgetAndAtAWrongText(t *testing.T) {
	var m mapping
	check := func(name, input, output string, scan func(m *mapping) bool, mapped, read int, whole bool) {
		t.Helper()
		calls := record(t)
		startMapping(t, &m, []byte(output), input)
		before := scannedBytes.Load()
		complete := scan(&m)
		m.finish(complete)
		if complete != whole || scannedBytes.Load()-before != uint64(read) { //nolint:gosec // The counts are small.
			t.Errorf("%s: complete: %v, %d bytes read, want %v and %d", name, complete, scannedBytes.Load()-before, whole, read)
		}
		for i, origin := range origins(t, *calls, len(output)) {
			if (i < mapped) != (origin >= 0) {
				t.Errorf("%s: output byte %d has the origin %d, with %d mapped bytes", name, i, origin, mapped)
				return
			}
		}
	}
	// The last escape before the budget ends 1 byte after it: the scan does not read it.
	escaped := strings.Repeat("a", scanBudget-2) + "%20" + strings.Repeat("b", 100)
	unescaped, err := url.QueryUnescape(escaped)
	if err != nil {
		t.Fatal(err)
	}
	check("unescape", escaped, unescaped, func(m *mapping) bool { return mapUnescaped(m, escaped) }, scanBudget-2, scanBudget-2, false)
	plain := strings.Repeat("a ", scanBudget/2+50)
	check("escape", plain, url.PathEscape(plain), func(m *mapping) bool { return mapEscaped(m, plain, url.PathEscape(plain)) }, 2*scanBudget, scanBudget, false)

	// An output that is not the transformed input gives the unknown origin to all bytes.
	check("a short escape", "ab%4", "abA", func(m *mapping) bool { return mapUnescaped(m, "ab%4") }, 0, 2, false)
	check("another output size", "a%41", "aAb", func(m *mapping) bool { return mapUnescaped(m, "a%41") }, 0, 4, true)
	check("another escaped text", "a b", "a%21b", func(m *mapping) bool { return mapEscaped(m, "a b", "a%21b") }, 0, 2, false)
	check("a percent sign that is not escaped", "a%b", "a%b", func(m *mapping) bool { return mapEscaped(m, "a%b", "a%b") }, 0, 2, false)
}

func TestUnescapedScanReadsNoByteAfterTheBudget(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		mapped      int
	}{
		// The scan must not read this escape, which net/url does not accept: it starts at the budget.
		{"an escape that starts at the budget", strings.Repeat("a", scanBudget) + "%4", scanBudget},
		{"an escape that the budget cuts", strings.Repeat("a", scanBudget-1) + "%41b", scanBudget - 1},
	} {
		output := make([]byte, len(tc.input))
		calls := record(t)
		var m mapping
		startMapping(t, &m, output, tc.input)
		before := scannedBytes.Load()
		complete := mapUnescaped(&m, tc.input)
		failed := m.failed
		m.finish(complete)
		if complete || failed || scannedBytes.Load()-before != uint64(tc.mapped) { //nolint:gosec // The count is small.
			t.Errorf("%s: complete: %v, failed: %v, %d bytes read, want %d", tc.name, complete, failed, scannedBytes.Load()-before, tc.mapped)
		}
		for i, origin := range origins(t, *calls, len(output)) {
			if (i < tc.mapped && origin != i) || (i >= tc.mapped && origin != -2) {
				t.Errorf("%s: output byte %d has the origin %d", tc.name, i, origin)
				break
			}
		}
	}
}
