// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// mapCall is one call of the range table that a mapping made.
type mapCall struct {
	offset   int
	size     int
	segments []heapranges.Segment
}

// record makes the mappings of the test give their segments to the returned list instead of the range table.
func record(t *testing.T, output []byte) *[]mapCall {
	t.Helper()
	var calls []mapCall
	previous := mapRanges
	mapRanges = func(dst unsafe.Pointer, size uintptr, _ []heapranges.Input, segments []heapranges.Segment, _ heapranges.Kind, _ heapranges.Owner) bool {
		calls = append(calls, mapCall{
			offset:   int(uintptr(dst) - uintptr(unsafe.Pointer(unsafe.SliceData(output)))),
			size:     int(size), //nolint:gosec // The test outputs are small.
			segments: append([]heapranges.Segment(nil), segments...),
		})
		return true
	}
	t.Cleanup(func() { mapRanges = previous })
	return &calls
}

// origins returns, for each output byte, the input offset of the first byte that made it, -1 for a constant
// byte, and -2 for a byte with the unknown origin.
func origins(t *testing.T, calls []mapCall, size int) []int {
	t.Helper()
	result := make([]int, 0, size)
	for _, call := range calls {
		if call.offset != len(result) {
			t.Fatalf("a call starts at byte %d, want %d", call.offset, len(result))
		}
		if len(call.segments) > heapranges.MaxSegments {
			t.Fatalf("a call has %d segments", len(call.segments))
		}
		covered := 0
		for _, segment := range call.segments {
			if int(segment.DstOff) != covered {
				t.Fatalf("a segment starts at byte %d, want %d", segment.DstOff, covered)
			}
			for range segment.DstLen {
				switch {
				case segment.Flags&heapranges.SegmentUnknown != 0:
					result = append(result, -2)
				case segment.SrcLen == 0:
					result = append(result, -1)
				default:
					result = append(result, int(segment.SrcOff))
				}
			}
			covered += int(segment.DstLen)
		}
		if covered != call.size {
			t.Fatalf("the segments of a call cover %d bytes of %d", covered, call.size)
		}
	}
	if len(result) != size {
		t.Fatalf("the calls cover %d bytes of %d", len(result), size)
	}
	return result
}

func startMapping(t *testing.T, m *mapping, output []byte, input string) {
	t.Helper()
	if !m.start(unsafe.Pointer(unsafe.SliceData(output)), len(output), unsafe.Pointer(unsafe.StringData(input)), len(input), heapranges.Private, heapranges.NoOwner) {
		t.Fatal("the mapping did not start")
	}
}

func TestQuotedWidthIsTheWidthOfStrconv(t *testing.T) {
	check := func(text string) {
		for _, ascii := range []bool{false, true} {
			want := strconv.Quote(text)
			if ascii {
				want = strconv.QuoteToASCII(text)
			}
			got := 2
			for offset := 0; offset < len(text); {
				r, width := utf8.DecodeRuneInString(text[offset:])
				got += quotedWidth(r, width, ascii)
				offset += width
			}
			if got != len(want) {
				t.Fatalf("%q (ASCII only: %v): %d bytes, strconv gives %d", text, ascii, got, len(want))
			}
		}
	}
	for r := rune(0); r < 0x3100; r++ {
		check(string(r))
	}
	for _, r := range []rune{0xd7ff, 0xe000, 0xfeff, 0xfffd, 0xffff, 0x10000, 0x1f600, 0xe0001, 0x10ffff} {
		check(string(r))
	}
	for b := 0x80; b < 0x100; b++ {
		check(string([]byte{byte(b)}))
		check(string([]byte{0xe2, byte(b)}))
	}
	check("a\xffb\xc0\xafc\xed\xa0\x80")
}

func TestQuotedSegmentsFollowTheOutput(t *testing.T) {
	input := "a\"é\n\x00\xff😀z"
	for _, ascii := range []bool{false, true} {
		want := strconv.Quote(input)
		if ascii {
			want = strconv.QuoteToASCII(input)
		}
		output := []byte(want)
		calls := record(t, output)
		var m mapping
		startMapping(t, &m, output, input)
		scan := mapQuoted(&m, input, len(input), ascii)
		m.finish(scan.complete)
		if !scan.complete || scan.bytes != len(want) || scan.runes != utf8.RuneCountInString(want) {
			t.Fatalf("scan %+v of %q, want %d bytes and %d runes", scan, want, len(want), utf8.RuneCountInString(want))
		}
		// The offsets of the runes of the input: a 0, " 1, é 2, \n 4, NUL 5, 0xff 6, the emoji 7, z 11.
		expected := []int{-1, 0, 1, 1, 2, 2, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 11, -1}
		if ascii {
			expected = []int{-1, 0, 1, 1, 2, 2, 2, 2, 2, 2, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 11, -1}
		}
		if got := origins(t, *calls, len(output)); !reflect.DeepEqual(got, expected) {
			t.Fatalf("ASCII only %v: origins %v, want %v", ascii, got, expected)
		}
	}
}

func TestQuotedScanStopsAtTheRuneLimitAndAtTheBudget(t *testing.T) {
	output := make([]byte, 4)
	record(t, output)
	var m mapping
	startMapping(t, &m, output, "héllo")
	if scan := mapQuoted(&m, "héllo", 2, false); !scan.complete || scan.bytes != 5 || scan.runes != 4 {
		t.Fatalf("2 runes of %q: %+v", "héllo", scan)
	}

	// The last rune before the budget ends 1 byte after it: the scan does not read it.
	input := strings.Repeat("a", scanBudget-1) + "é" + strings.Repeat("\n", 100)
	output = make([]byte, 2*len(input))
	calls := record(t, output)
	startMapping(t, &m, output, input)
	before := scannedBytes.Load()
	scan := mapQuoted(&m, input, len(input), false)
	m.finish(scan.complete)
	if scan.complete || scan.bytes != scanBudget || scannedBytes.Load()-before != scanBudget-1 {
		t.Fatalf("scan %+v, %d bytes read", scan, scannedBytes.Load()-before)
	}
	got := origins(t, *calls, len(output))
	for i, origin := range got {
		want := i - 1
		switch {
		case i == 0:
			want = -1
		case i >= scanBudget:
			want = -2
		}
		if origin != want {
			t.Fatalf("output byte %d: origin %d, want %d", i, origin, want)
		}
	}
	if len(*calls) != scanBudget/heapranges.MaxSegments+1 {
		t.Fatalf("%d calls of the range table", len(*calls))
	}

	// The byte before the budget starts a rune, and only the byte after the budget tells that the rune is
	// not valid: the scan does not read it.
	input = strings.Repeat("a", scanBudget-1) + "\xc3" + "a"
	output = make([]byte, 2*len(input))
	record(t, output)
	startMapping(t, &m, output, input)
	before = scannedBytes.Load()
	scan = mapQuoted(&m, input, len(input), false)
	m.finish(scan.complete)
	if scan.complete || scan.bytes != scanBudget || scannedBytes.Load()-before != scanBudget-1 {
		t.Fatalf("scan %+v, %d bytes read", scan, scannedBytes.Load()-before)
	}
}

func TestHexSegmentsFollowTheOutput(t *testing.T) {
	input := "\x00az\xff"
	for _, format := range []string{"%x", "%X", "% x", "%#x", "%# X", "%.2x", "%# .3x", "%.0x", "%.9x"} {
		want := fmt.Sprintf(format, input)
		shape := hexShape{count: len(input), prefix: strings.Contains(format, "#"), separated: strings.Contains(format, " ")}
		if _, precision, found := strings.Cut(format, "."); found {
			count, err := strconv.Atoi(strings.TrimRight(precision, "xX"))
			if err != nil {
				t.Fatal(err)
			}
			shape.count = min(shape.count, count)
		}
		if shape.width() != len(want) {
			t.Fatalf("%s: width %d, fmt gives %q", format, shape.width(), want)
		}
		if len(want) == 0 {
			continue
		}
		output := []byte(want)
		calls := record(t, output)
		var m mapping
		startMapping(t, &m, output, input)
		m.finish(mapHex(&m, shape))
		digits := 0
		for i, origin := range origins(t, *calls, len(output)) {
			switch {
			case origin >= 0:
				digits++
				if pair := fmt.Sprintf("%02x", input[origin]); !strings.EqualFold(want[i:i+1], pair[:1]) && !strings.EqualFold(want[i:i+1], pair[1:]) {
					t.Fatalf("%s: byte %d of %q comes from input byte %d", format, i, want, origin)
				}
			case origin != -1 || !strings.ContainsRune("0xX ", rune(want[i])):
				t.Fatalf("%s: byte %d of %q has origin %d", format, i, want, origin)
			}
		}
		if digits != 2*shape.count {
			t.Fatalf("%s: %d bytes of %q come from the input", format, digits, want)
		}
	}

	// The input bytes after the budget give output bytes with the unknown origin.
	output := make([]byte, 2*(scanBudget+10))
	calls := record(t, output)
	var m mapping
	startMapping(t, &m, output, strings.Repeat("a", scanBudget+10))
	complete := mapHex(&m, hexShape{count: scanBudget + 10})
	m.finish(complete)
	got := origins(t, *calls, len(output))
	if complete || got[2*scanBudget-1] != scanBudget-1 || got[2*scanBudget] != -2 || got[len(got)-1] != -2 {
		t.Fatalf("complete %v, origins at the budget %v", complete, got[2*scanBudget-2:2*scanBudget+2])
	}
}

func TestMappingWithAWrongLengthGivesTheUnknownOrigin(t *testing.T) {
	for name, build := range map[string]func(m *mapping){
		"too short": func(m *mapping) { m.constant(1); m.from(2, 0, 1) },
		"too long":  func(m *mapping) { m.constant(3); m.from(2, 0, 1); m.from(2, 1, 1) },
		"after groups": func(m *mapping) {
			for range 3000 {
				m.from(1, 0, 1)
			}
			m.from(4000, 0, 1)
		},
	} {
		output := make([]byte, 6000)
		calls := record(t, output)
		var m mapping
		startMapping(t, &m, output[:6], "ab")
		if name == "after groups" {
			startMapping(t, &m, output, "ab")
		}
		build(&m)
		m.finish(true)
		last := (*calls)[len(*calls)-1]
		if last.offset != 0 || len(last.segments) != 1 || last.segments[0].Flags != heapranges.SegmentUnknown|heapranges.SegmentSensitive || int(last.segments[0].DstLen) != last.size {
			t.Fatalf("%s: last call %+v", name, last)
		}
	}
	var m mapping
	// The size is not a constant: a constant of more than 4 GiB does not compile where int has 32 bits.
	shift := 33
	if m.start(nil, 0, nil, 0, heapranges.Private, heapranges.NoOwner) || (strconv.IntSize == 64 && m.start(nil, 1<<shift, nil, 0, heapranges.Private, heapranges.NoOwner)) {
		t.Fatal("a mapping started for an output of 0 bytes or of more than 4 GiB")
	}
}

func TestSupportedMinor(t *testing.T) {
	t.Cleanup(func() { goVersion = runtimeVersion })
	for version, want := range map[string]bool{
		"go1.26": true, "go1.26.11": true, "go1.27.5": true, "go1.27rc1": true, "go1.27.0 X:nodwarf5": true,
		"go1.25.9": false, "go1.28.0": false, "go1.260": false, "go1.2": false, "devel go1.28-abcdef": false, "": false,
	} {
		goVersion = func() string { return version }
		if supportedMinor() != want {
			t.Errorf("%q: supported %v, want %v", version, !want, want)
		}
	}
}

// stateProbe compares the fields that the layout check found with the state that fmt gives to a Formatter.
type stateProbe struct {
	t      *testing.T
	layout fmtLayout
	// formatter is the offset of the formatter in the printer.
	formatter uintptr
}

func (p stateProbe) Format(state fmt.State, _ rune) {
	printer := reflect.ValueOf(state).UnsafePointer()
	f := formatter{p: unsafe.Add(printer, p.formatter), layout: &p.layout}
	width, hasWidth := state.Width()
	precision, hasPrecision := state.Precision()
	if f.flag(p.layout.widPresent) != hasWidth || f.flag(p.layout.precPresent) != hasPrecision || (hasWidth && f.int(p.layout.wid) != width) || (hasPrecision && f.int(p.layout.prec) != precision) {
		p.t.Errorf("width or precision: fmt gives %d (%v) and %d (%v)", width, hasWidth, precision, hasPrecision)
	}
	for flag, offset := range map[rune]uintptr{'-': p.layout.minus, '+': p.layout.plus, '#': p.layout.sharp, ' ': p.layout.space, '0': p.layout.zero} {
		if f.flag(offset) != state.Flag(int(flag)) {
			p.t.Errorf("flag %q: fmt gives %v", flag, state.Flag(int(flag)))
		}
	}
	_, _ = state.Write([]byte("probe"))
	if got := f.buffer(); !strings.HasSuffix(string(got), "probe") {
		p.t.Errorf("buffer of the formatter: %q", got)
	}
	if got := *(*[]byte)(unsafe.Add(printer, p.layout.printerBuf)); !strings.HasSuffix(string(got), "probe") {
		p.t.Errorf("buffer of the printer: %q", got)
	}
}

func TestFmtLayoutMatchesTheStateOfFmt(t *testing.T) {
	layout, ok := probeFmtLayout()
	if !supportedMinor() {
		t.Skipf("unsupported Go version %s", runtimeVersion())
	}
	// With the verb v, fmt keeps the plus and the sharp flags in other fields: the wrappers do not hook that verb.
	if !ok {
		t.Fatal("the layout check failed on a supported Go version")
	}
	var printer reflect.Type
	_ = fmt.Sprint(layoutProbe{printer: &printer})
	field, _ := printer.Elem().FieldByName("fmt")
	probe := stateProbe{t: t, layout: layout, formatter: field.Offset}
	for _, format := range []string{"%s", "%-8s", "%+.3q", "%# 012.5x", "%08d", "%-+#x"} {
		if got := fmt.Sprintf("<"+format+">", probe); got != "<probe>" {
			t.Errorf("%s: %q", format, got)
		}
	}
	layoutFailure = true
	t.Cleanup(func() { layoutFailure = false })
	if _, ok := probeFmtLayout(); ok {
		t.Fatal("a forced layout difference passed the check")
	}
}
