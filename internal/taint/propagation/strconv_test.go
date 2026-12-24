// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// checkSegments maps output from input with scan, and checks that the segments cover the output in order, and
// that each segment with input bytes has the output bytes that transform gives for these input bytes alone.
func checkSegments(t *testing.T, name, input, output string, scan func(m *mapping) bool, transform func(part string) string) {
	t.Helper()
	calls := record(t)
	var m mapping
	startMapping(t, &m, []byte(output), input)
	complete := scan(&m)
	m.finish(complete)
	if !complete || m.failed {
		t.Errorf("%s: the scan of %q is complete: %v, failed: %v", name, input, complete, m.failed)
		return
	}
	covered := 0
	for _, call := range *calls {
		for _, segment := range call.segments {
			from, to := call.offset+int(segment.DstOff), call.offset+int(segment.DstOff+segment.DstLen)
			if from != covered || to > len(output) || segment.Flags != 0 {
				t.Errorf("%s: segment %+v of %q starts at byte %d, want %d", name, segment, input, from, covered)
				return
			}
			covered = to
			if segment.SrcLen == 0 {
				continue
			}
			part := input[segment.SrcOff : segment.SrcOff+segment.SrcLen]
			if got := transform(part); got != output[from:to] {
				t.Errorf("%s: %q of %q gives %q, and its segment has %q", name, part, input, got, output[from:to])
			}
		}
	}
	if covered != len(output) {
		t.Errorf("%s: the segments of %q cover %d bytes of %d", name, input, covered, len(output))
	}
}

func TestQuotedWidthOfGraphicCharacters(t *testing.T) {
	check := func(text string) {
		want := strconv.QuoteToGraphic(text)
		got := 2
		for offset := 0; offset < len(text); {
			r, width := utf8.DecodeRuneInString(text[offset:])
			got += quotedWidth(r, width, false, true)
			offset += width
		}
		if got != len(want) {
			t.Fatalf("%q: %d bytes, strconv gives %d", text, got, len(want))
		}
	}
	for r := rune(0); r < 0x3100; r++ {
		check(string(r))
	}
	for _, r := range []rune{0xd7ff, 0xe000, 0xfeff, 0xfffd, 0xffff, 0x10000, 0x1f600, 0xe0001, 0x10ffff} {
		check(string(r))
	}
	check("a\xffb\xc0\xafc\u00a0\u3000")
}

func TestUnquotedSegmentsFollowTheOutput(t *testing.T) {
	texts := []string{"plain", "a\"é\n\x00\xff😀z", "tab\there", "\a\b\f\n\r\t\v\\'\"", "\u00ad\u00e9\U000e0001", "'", "\x80\xfe", ""}
	unquote := func(quote string) func(string) string {
		return func(part string) string {
			got, err := strconv.Unquote(quote + part + quote)
			if err != nil {
				t.Errorf("%q is not a part of a quoted text: %v", part, err)
			}
			return got
		}
	}
	for _, text := range texts {
		for name, quoted := range map[string]string{"Quote": strconv.Quote(text), "QuoteToASCII": strconv.QuoteToASCII(text), "QuoteToGraphic": strconv.QuoteToGraphic(text)} {
			if text == "" {
				continue
			}
			// Text after the closing quote is not a part of the quoted text.
			checkSegments(t, name, quoted+" and more", text, func(m *mapping) bool { return mapUnquoted(m, quoted+" and more") }, unquote(`"`))
		}
	}
	// Each form of an escape, and a byte that is not valid UTF-8, which strconv replaces with 3 bytes.
	for _, quoted := range []string{"\"\\x41\\101\\u00e9\\U0001f600\"", "\"a\x80b\"", `"\377\xff"`} {
		want, err := strconv.Unquote(quoted)
		if err != nil {
			t.Fatalf("%q: %v", quoted, err)
		}
		checkSegments(t, "escape forms", quoted, want, func(m *mapping) bool { return mapUnquoted(m, quoted) }, unquote(`"`))
	}
	for _, quoted := range []string{`'a'`, `'\n'`, `'\''`, `'é'`, `'\u00e9'`, `'\x41'`} {
		want, err := strconv.Unquote(quoted)
		if err != nil {
			t.Fatalf("%q: %v", quoted, err)
		}
		checkSegments(t, "character literal", quoted, want, func(m *mapping) bool { return mapUnquoted(m, quoted) }, unquote(`'`))
	}
	raw := "`a\rb\r\rc\\n\"d`"
	checkSegments(t, "raw string", raw, "abc\\n\"d", func(m *mapping) bool { return mapUnquoted(m, raw) }, func(part string) string { return part })
}

func TestUnquotedScanStopsAtTheBudgetAndAtAWrongText(t *testing.T) {
	// The last escape before the budget ends 1 byte after it: the scan does not read it.
	input := `"` + strings.Repeat("a", scanBudget-2) + `\n` + strings.Repeat(`\t`, 100) + `"`
	want, err := strconv.Unquote(input)
	if err != nil {
		t.Fatal(err)
	}
	calls := record(t)
	var m mapping
	startMapping(t, &m, []byte(want), input)
	before := scannedBytes.Load()
	complete := mapUnquoted(&m, input)
	m.finish(complete)
	if complete || m.failed || scannedBytes.Load()-before != scanBudget-1 {
		t.Fatalf("complete: %v, failed: %v, %d bytes read", complete, m.failed, scannedBytes.Load()-before)
	}
	for i, origin := range origins(t, *calls, len(want)) {
		if want := i + 1; (i < scanBudget-2 && origin != want) || (i >= scanBudget-2 && origin != -2) {
			t.Fatalf("output byte %d has the origin %d", i, origin)
		}
	}

	// A text that strconv does not accept, and an output of another size, give the unknown origin to all bytes.
	for _, tc := range []struct{ input, output string }{{`"a\qb"`, "ab"}, {`"abc"`, "ab"}, {`"ab"`, "abc"}, {"abc", "abc"}} {
		calls := record(t)
		startMapping(t, &m, []byte(tc.output), tc.input)
		m.finish(mapUnquoted(&m, tc.input))
		for i, origin := range origins(t, *calls, len(tc.output)) {
			if origin != -2 {
				t.Errorf("%q for %q: output byte %d has the origin %d", tc.input, tc.output, i, origin)
			}
		}
	}
}

func TestQuotedBeforeGrowthIsWhatStrconvWrites(t *testing.T) {
	// 0xfe is never a byte of a quoted form.
	const free = 0xfe
	appenders := []struct {
		name           string
		quote          func([]byte, string) []byte
		ascii, graphic bool
	}{
		{"AppendQuote", strconv.AppendQuote, false, false},
		{"AppendQuoteToASCII", strconv.AppendQuoteToASCII, true, false},
		{"AppendQuoteToGraphic", strconv.AppendQuoteToGraphic, false, true},
	}
	for _, text := range []string{"", "a", "plain text", "a\"é\n\x00\xff😀z", "\\\"\\\"", "\a\b\f\n\r\t\v", "é😀é😀", "\u00a0\u3000\u00ad", "\U000e0001\x7f\x01", "\x80\xfe\xff"} {
		for _, appender := range appenders {
			quoted := len(appender.quote(nil, text))
			for room := 0; room < quoted; room++ {
				for _, prefix := range []int{0, 3} {
					old := make([]byte, prefix+room)
					for i := prefix; i < len(old); i++ {
						old[i] = free
					}
					out := appender.quote(old[:prefix], text)
					if len(old) != 0 && &out[0] == &old[0] {
						t.Fatalf("%s of %q with a room of %d bytes did not take a new array", appender.name, text, room)
					}
					written := 0
					for written < room && old[prefix+written] != free {
						written++
					}
					if got := quotedBeforeGrowth(text, room, appender.ascii, appender.graphic); got != written {
						t.Errorf("%s of %q with a room of %d bytes after %d bytes: %d bytes before the growth, strconv wrote %d", appender.name, text, room, prefix, got, written)
					}
				}
			}
		}
	}
	// After the scan budget, the result is the whole room.
	long := strings.Repeat("a", scanBudget+10)
	if got := quotedBeforeGrowth(long, len(long)+1, false, false); got != len(long)+1 {
		t.Errorf("a text longer than the scan budget: %d bytes, want %d", got, len(long)+1)
	}
}

func TestUnquotedScanReadsNoByteAfterTheBudget(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		mapped      int
	}{
		// The scan must not read this escape, which strconv does not accept: it starts at the budget.
		{"an escape that starts at the budget", `"` + strings.Repeat("a", scanBudget-1) + `\q` + `b"`, scanBudget - 1},
		{"a rune that the budget cuts", `"` + strings.Repeat("a", scanBudget-2) + "é" + `b"`, scanBudget - 2},
		{"a raw string", "`" + strings.Repeat("a", scanBudget-1) + "b`", scanBudget - 1},
	} {
		output := make([]byte, len(tc.input))
		calls := record(t)
		var m mapping
		startMapping(t, &m, output, tc.input)
		before := scannedBytes.Load()
		complete := mapUnquoted(&m, tc.input)
		failed := m.failed
		m.finish(complete)
		if complete || failed || scannedBytes.Load()-before != uint64(tc.mapped)+1 { //nolint:gosec // The count is small.
			t.Errorf("%s: complete: %v, failed: %v, %d bytes read, want %d", tc.name, complete, failed, scannedBytes.Load()-before, tc.mapped+1)
		}
		for i, origin := range origins(t, *calls, len(output)) {
			if want := i + 1; (i < tc.mapped && origin != want) || (i >= tc.mapped && origin != -2) {
				t.Errorf("%s: output byte %d has the origin %d", tc.name, i, origin)
				break
			}
		}
	}
}
