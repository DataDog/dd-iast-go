// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// sensitiveBit is the bit of an origin that keeps its bytes redacted.
const sensitiveBit heapranges.Origin = 1 << 54

// exposedPath is the flag of a range whose bytes were, at some time, in memory that the application can write.
const exposedPath uint8 = 2

// kept keeps the source values on the heap.
var kept [][]byte

// The values of these tests stay live while the tests use their addresses.

func bytesData(b []byte) unsafe.Pointer {
	return unsafe.Pointer(unsafe.SliceData(b)) //nolint:gosec // See the comment above.
}

func stringData(s string) unsafe.Pointer {
	return unsafe.Pointer(unsafe.StringData(s)) //nolint:gosec // See the comment above.
}

// bytesText returns a string that shares the memory of b, with its ranges.
func bytesText(b []byte) string {
	return unsafe.String(unsafe.SliceData(b), len(b)) //nolint:gosec // See the comment above.
}

// sprintf is fmt.Sprintf. The linters reject some of the calls that these tests need, when they are direct: a
// string with %s, a missing operand, and a wrong verb.
var sprintf = fmt.Sprintf

// sourceValue returns a string with the given text, which is a source of the request of ctx, and its origin.
func sourceValue(ctx context.Context, t *testing.T, name, text string) (string, heapranges.Origin) {
	t.Helper()
	value := append([]byte(nil), text...)
	kept = append(kept, value)
	p := bytesData(value)
	if !owner.AddSource(ctx, p, uintptr(len(value)), heapranges.Immutable, constants.OriginHttpRequestParameter, name, text) {
		t.Fatalf("cannot make the source %q", name)
	}
	ranges := heapranges.Ranges(p, uintptr(len(value)), nil)
	if len(ranges) != 1 {
		t.Fatalf("source %q: ranges %+v", name, ranges)
	}
	return bytesText(value), ranges[0].Origin
}

func stringRanges(s string) []heapranges.Range {
	if s == "" {
		return nil
	}
	return heapranges.Ranges(stringData(s), uintptr(len(s)), nil)
}

// fixture has a value with 2 sources and a clean part between them.
type fixture struct {
	ctx context.Context
	// first is `a"é` (4 bytes) from the source A, and last is the emoji and `z` (5 bytes) from the source B.
	first, last string
	// value is first, a newline and a zero byte that are clean, then last. Its mask is AAAA..BBBBB.
	value string
	a, b  heapranges.Origin
	// body is the label that a read of the body of the request sets.
	body heapranges.Origin
}

func newFixture(t *testing.T) (fixture, func()) {
	t.Helper()
	ctx, body, finish := sampledRequest(t)
	f := fixture{ctx: ctx, body: body}
	f.first, f.a = sourceValue(ctx, t, "a", "a\"é")
	f.last, f.b = sourceValue(ctx, t, "b", "😀z")
	f.value = f.first + "\n\x00" + f.last
	if got := f.mask(f.value); got != "AAAA..BBBBB" {
		t.Fatalf("the value has the mask %s", got)
	}
	return f, finish
}

// mask gives 1 character for each byte of s: "." for a clean byte, "A" or "B" for a byte of that source, "?" for
// the unknown origin, and "#" for another origin.
func (f fixture) mask(s string) string {
	result := []byte(strings.Repeat(".", len(s)))
	for _, r := range stringRanges(s) {
		letter := byte('#')
		switch origin := r.Origin &^ sensitiveBit; {
		case r.Flags&1 != 0 || origin&(1<<40-1) == 0:
			letter = '?'
		case origin == f.a:
			letter = 'A'
		case origin == f.b:
			letter = 'B'
		}
		for i := r.Off; i < r.Off+r.Len; i++ {
			result[i] = letter
		}
	}
	return string(result)
}

func repeat(mask string, n int) string { return strings.Repeat(mask, n) }

// stringer, failure and writer give their text to fmt through a method.
type stringer struct{ text string }

// methodCalls counts the calls of the methods that fmt calls on its operands.
var methodCalls int

func (s stringer) String() string {
	methodCalls++
	return s.text
}

type failure struct{ text string }

func (f failure) Error() string {
	methodCalls++
	return f.text
}

type writer struct {
	text  string
	panic bool
}

func (w writer) Format(state fmt.State, verb rune) {
	methodCalls++
	if w.panic {
		panic("the callback panics")
	}
	_, _ = state.Write([]byte(string(verb) + ":"))
	_, _ = io.WriteString(state, w.text)
}

// maskWriter is an io.Writer of the application that looks at the ranges of the bytes that it gets.
type maskWriter struct {
	f    fixture
	mask string
}

func (w *maskWriter) Write(p []byte) (int, error) {
	w.mask += w.f.mask(bytesText(p))
	return len(p), nil
}

func TestFmtMappedVerbs(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer finish()
	if !knobs.FmtReady() {
		t.Fatal("the fmt wrappers are off")
	}
	quoted := ".AAAAA......BBBBB."
	hex := repeat("A", 8) + "...." + repeat("B", 10)
	spaced := "AA.AA.AA.AA.......BB.BB.BB.BB.BB"
	prefixed := repeat("..AA.", 4) + repeat(".....", 2) + repeat("..BB.", 5)
	// Another source: its mask is ###.
	plain, _ := sourceValue(f.ctx, t, "c", "a b")
	exposed := []byte(f.value)
	for _, tc := range []struct {
		format string
		arg    any
		text   string
		mask   string
	}{
		{"%q", f.value, `"a\"é\n\x00😀z"`, quoted},
		{"%+q", f.value, `"a\"\` + `u00e9\n\x00\U0001f600z"`, "." + repeat("A", 9) + "......" + repeat("B", 11) + "."},
		{"%#q", f.value, `"a\"é\n\x00😀z"`, quoted},
		{"%22q", f.value, `        "a\"é\n\x00😀z"`, "........" + quoted},
		{"%-22q|", f.value, `"a\"é\n\x00😀z"        |`, quoted + "........."},
		{"%022q", f.value, `00000000"a\"é\n\x00😀z"`, "........" + quoted},
		{"%.2q", f.value, `"a\""`, ".AAA."},
		{"%.5q", f.value, `"a\"é\n\x00"`, ".AAAAA......."},
		{"%10.2q", f.value, `     "a\""`, "......AAA."},
		{"%-10.2q|", f.value, `"a\""     |`, ".AAA......."},
		{"%.0q", f.value, `""`, ".."},
		{"%q", stringer{text: f.value}, `"a\"é\n\x00😀z"`, quoted},
		{"%q", failure{text: f.value}, `"a\"é\n\x00😀z"`, quoted},
		{"%q", exposed, `"a\"é\n\x00😀z"`, quoted},
		{"%q", "clean \"text\"", `"clean \"text\""`, repeat(".", 16)},
		// A back-quoted output is a copy of the value.
		{"%#q", plain, "`a b`", ".###."},
		{"%#8q", plain, "   `a b`", "....###."},
		{"%-#8q|", plain, "`a b`   |", ".###....."},

		{"%x", f.value, "6122c3a90a00f09f98807a", hex},
		{"%X", f.value, "6122C3A90A00F09F98807A", hex},
		{"% x", f.value, "61 22 c3 a9 0a 00 f0 9f 98 80 7a", spaced},
		{"%#x", f.value, "0x6122c3a90a00f09f98807a", ".." + hex},
		{"%# X", f.value, "0X61 0X22 0XC3 0XA9 0X0A 0X00 0XF0 0X9F 0X98 0X80 0X7A", prefixed[:len(prefixed)-1]},
		{"%30x", f.value, "        6122c3a90a00f09f98807a", "........" + hex},
		{"%-30x|", f.value, "6122c3a90a00f09f98807a        |", hex + "........."},
		{"%030x", f.value, "000000006122c3a90a00f09f98807a", "........" + hex},
		{"%.2x", f.value, "6122", "AAAA"},
		{"%.5x", f.value, "6122c3a90a", "AAAAAAAA.."},
		{"%# 20.2x", f.value, "           0x61 0x22", repeat(".", 13) + "AA...AA"},
		{"%-# 12.2x|", f.value, "0x61 0x22   |", "..AA...AA...."},
		{"%.0x", f.value, "", ""},
		{"%8.0x|", f.value, "        |", "........."},
		{"%x", exposed, "6122c3a90a00f09f98807a", hex},
		{"% x", exposed, "61 22 c3 a9 0a 00 f0 9f 98 80 7a", spaced},
		{"%x", stringer{text: f.value}, "6122c3a90a00f09f98807a", hex},
		{"%x", "clean", "636c65616e", repeat(".", 10)},
	} {
		got := fmt.Sprintf(tc.format, tc.arg)
		if got != tc.text {
			t.Errorf("%s of %T: text %q, want %q", tc.format, tc.arg, got, tc.text)
			continue
		}
		if mask := f.mask(got); mask != tc.mask {
			t.Errorf("%s of %T: %q has the mask\n%s, want\n%s", tc.format, tc.arg, got, mask, tc.mask)
		}
	}
	// A mapped output keeps no mark. Its ranges can have the "exposed path" flag: the buffer of fmt is memory that
	// the application can write after it grows with ranges in it, and this depends on the pool of fmt.
	for _, r := range stringRanges(fmt.Sprintf("%q|%x", f.value, f.value)) {
		if r.Flags&^exposedPath != 0 || r.Marks != 0 {
			t.Errorf("range %+v of a mapped output has a mark, or a flag that is not the exposed path", r)
		}
	}
	// A goroutine with no request keeps the origins too.
	done := make(chan string)
	go func() { done <- fmt.Sprintf("%q", f.value) }()
	if got := <-done; f.mask(got) != quoted {
		t.Errorf("goroutine with no request: mask %s", f.mask(got))
	}
}

func TestFmtExactCopies(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer finish()
	value := "AAAA..BBBBB"
	// Another source: its mask is #.
	format, _ := sourceValue(f.ctx, t, "c", "ab%dcd%se")
	exposed := []byte(f.value)
	check := func(name, got, text, mask string) {
		t.Helper()
		if got != text {
			t.Errorf("%s: text %q, want %q", name, got, text)
		} else if found := f.mask(got); found != mask {
			t.Errorf("%s: %q has the mask\n%s, want\n%s", name, got, found, mask)
		}
	}
	check("%s", sprintf("%s", f.value), f.value, value)
	check("%v", fmt.Sprintf("%v", f.value), f.value, value)
	check("Sprint", fmt.Sprint(f.value), f.value, value)
	check("Sprint of 2 strings", fmt.Sprint(f.first, f.last), f.first+f.last, "AAAABBBBB")
	check("Sprintln", fmt.Sprintln(f.value, 7), f.value+" 7\n", value+"...")
	check("width", fmt.Sprintf("%11s", f.value), "    "+f.value, "...."+value)
	check("left width", fmt.Sprintf("%-11s|", f.value), f.value+"    |", value+".....")
	check("zero width", fmt.Sprintf("%011s", f.value), "0000"+f.value, "...."+value)
	check("precision", fmt.Sprintf("%.3s", f.value), f.first, "AAAA")
	check("width and precision", fmt.Sprintf("%6.5s|", f.value), " "+f.first+"\n\x00|", ".AAAA...")
	check("byte slice", sprintf("%s", exposed), f.value, value)
	check("byte slice with width", fmt.Sprintf("%-10.3s|", exposed), f.first+"       |", "AAAA........")
	check("String method", fmt.Sprintf("<%s>", stringer{text: f.value}), "<"+f.value+">", "."+value+".")
	check("String method with %v", fmt.Sprintf("%v", stringer{text: f.value}), f.value, value)
	check("Error method", fmt.Sprintf("%v", failure{text: f.value}), f.value, value)
	check("Formatter", fmt.Sprintf("%d|%s", writer{text: f.value}, writer{text: f.last}), "d:"+f.value+"|s:"+f.last, ".."+value+"...BBBBB")
	check("tainted format", fmt.Sprintf(format, 5, f.last), "ab5cd"+f.last+"e", "##.##BBBBB#")
	check("2 values and a number", fmt.Sprintf("%s|%d|%s", f.value, 42, f.last), f.value+"|42|"+f.last, value+"....BBBBB")
	check("Errorf", fmt.Errorf("query %s: %w", f.value, errors.New("failed")).Error(), "query "+f.value+": failed", "......"+value+"........")
	check("missing argument", sprintf("%s %s", f.last), f.last+" %!s(MISSING)", "BBBBB"+repeat(".", 13))
	check("wrong verb", sprintf("%d", f.last), "%!d(string="+f.last+")", repeat(".", 11)+"BBBBB.")

	// An io.Writer of the application gets the buffer of fmt with its ranges.
	seen := &maskWriter{f: f}
	if _, err := fmt.Fprintf(seen, "[%s]", f.value); err != nil || seen.mask != "."+value+"." {
		t.Errorf("Fprintf: the writer saw the mask %s (error %v)", seen.mask, err)
	}

	// A padding that does not fit makes fmt move its buffer with a copy that has no runtime hook.
	moved := fmt.Sprintf("%s%70000s|", f.value, "")
	if len(moved) != len(f.value)+70001 || f.mask(moved) != value+repeat(".", 70001) {
		t.Errorf("moved buffer: %d bytes, mask of the start %s", len(moved), f.mask(moved)[:20])
	}
	// The same for a buffer that grows in an append.
	grown := fmt.Sprintf("%s%s|%s", f.value, strings.Repeat("x", 100000), f.last)
	if len(grown) != len(f.value)+100006 || f.mask(grown) != value+repeat(".", 100001)+"BBBBB" {
		t.Errorf("grown buffer: %d bytes, mask of the start %s", len(grown), f.mask(grown)[:20])
	}

	// The ranges of a copy can have the "exposed path" flag, for the same reason as a mapped output.
	for _, r := range stringRanges(fmt.Sprintf("%s|%10s", f.first, f.last)) {
		if r.Flags&^exposedPath != 0 {
			t.Errorf("range %+v of a copy of a string has a flag that is not the exposed path", r)
		}
	}
	// A goroutine with no request keeps the origins, and a clean write leaves nothing.
	done := make(chan [2]string)
	go func() { done <- [2]string{fmt.Sprintf("%8s|", f.last), fmt.Sprintf("%8s|", "clean")} }()
	if got := <-done; f.mask(got[0]) != "......BBBBB." || f.mask(got[1]) != repeat(".", 9) {
		t.Errorf("goroutine with no request: masks %s and %s", f.mask(got[0]), f.mask(got[1]))
	}
}

func TestFmtPooledBufferIsClean(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer finish()
	for i := range 200 {
		if tainted := fmt.Sprintf("%s%s%s", f.value, f.value, f.last); f.mask(tainted) != "AAAA..BBBBBAAAA..BBBBBBBBBB" {
			t.Fatalf("round %d: mask %s", i, f.mask(tainted))
		}
		// fmt writes these bytes one by one, with no copy that could replace the ranges of an earlier value.
		for _, clean := range []string{fmt.Sprint([]int{}, struct{}{}, []int{}, [0]bool{}), fmt.Sprintln(), fmt.Sprintf("%c%c%c%c%c%c", 'a', 'b', 'c', 'd', 'e', 'f')} {
			if ranges := stringRanges(clean); len(ranges) != 0 {
				t.Fatalf("round %d: %q from a pooled buffer has the ranges %+v", i, clean, ranges)
			}
		}
	}
}

// offAndOn checks that a failed start check turns the fmt wrappers off with 1 log line and 1 count, that fmt
// then gives the same text with no range, and that the wrappers work again after a start with no failure.
func offAndOn(t *testing.T, failure, logged string) {
	t.Helper()
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer finish()
	if !knobs.FmtReady() || f.mask(sprintf("%s", f.last)) != "BBBBB" {
		t.Fatal("the fmt wrappers do not work before the check")
	}
	failures := telemetry.HeapTaintProbeFailures.Load()
	knobs.RestartFmt(failure)
	if knobs.FmtReady() || telemetry.HeapTaintProbeFailures.Load() != failures+1 {
		t.Fatalf("ready %v, %d failures counted", knobs.FmtReady(), telemetry.HeapTaintProbeFailures.Load()-failures)
	}
	fmt.Printf("expected log: %s\n", logged)
	for _, format := range []string{"%s", "%12s", "%x", "%q", "%-12q|"} {
		got := fmt.Sprintf(format, f.value)
		done := make(chan string)
		// A goroutine with no request gives the text of the original functions when the wrappers are on.
		go func() { done <- fmt.Sprintf(format, f.value) }()
		if want := <-done; got != want || len(stringRanges(got)) != 0 {
			t.Errorf("%s with the wrappers off: %q with the ranges %+v, want %q with no range", format, got, stringRanges(got), want)
		}
	}
	knobs.RestartFmt("")
	if !knobs.FmtReady() || f.mask(fmt.Sprintf("%s|%x", f.last, f.last)) != "BBBBB."+repeat("B", 10) {
		t.Fatal("the fmt wrappers do not work after a start with no failure")
	}
}

func TestFmtLayoutCheck(t *testing.T) {
	const logged = "fmt taint propagation disabled: the fields of the fmt printer changed"
	if !runChild(t) {
		if strings.Count(childOutput, logged) != 2 {
			t.Fatalf("the child logged the failure %d times:\n%s", strings.Count(childOutput, logged)-1, childOutput)
		}
		return
	}
	offAndOn(t, "layout", logged)
}

func TestFmtUnsupportedMinor(t *testing.T) {
	const logged = "fmt taint propagation disabled: unsupported Go version go1.25.0"
	if !runChild(t) {
		if strings.Count(childOutput, logged) != 2 {
			t.Fatalf("the child logged the failure %d times:\n%s", strings.Count(childOutput, logged)-1, childOutput)
		}
		return
	}
	offAndOn(t, "minor", logged)
}

func TestFmtSelfTestFindsAMissingHook(t *testing.T) {
	hooks := []string{"(*buffer).writeString", "(*buffer).write", "(*fmt).writePadding", "(*fmt).fmtSbx", "(*fmt).fmtQ", "(*pp).free"}
	if !runChild(t) {
		for _, hook := range hooks {
			if logged := "fmt taint propagation disabled: self-test: the hook of " + hook + " does not work"; strings.Count(childOutput, logged) != 1 {
				t.Errorf("the child logged %q %d times:\n%s", logged, strings.Count(childOutput, logged), childOutput)
			}
		}
		return
	}
	for _, hook := range hooks {
		knobs.RestartFmt(hook)
		if knobs.FmtReady() {
			t.Errorf("a failed self-test of %s left the fmt wrappers on", hook)
		}
	}
	knobs.RestartFmt("")
	if !knobs.FmtReady() {
		t.Fatal("the self-test fails with no forced failure")
	}
}

func TestSensitiveSourceStaysSensitive(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	ctx, _, finish := sampledRequest(t)
	defer finish()
	secret, sensitive := sourceValue(ctx, t, "password", "hunter2")
	plain, public := sourceValue(ctx, t, "page", "42")
	if sensitive&sensitiveBit == 0 || public&sensitiveBit != 0 {
		t.Fatalf("origins %#x and %#x", sensitive, public)
	}
	for _, format := range []string{"%s", "%x", "% X", "%q", "%+q", "%12s", "%-20x"} {
		got := fmt.Sprintf(format+"|"+format, secret, plain)
		bits := 0
		for _, r := range stringRanges(got) {
			switch r.Origin {
			case sensitive:
				bits |= 1
			case public:
				bits |= 2
			default:
				t.Errorf("%s: range %+v of %q has another origin", format, r, got)
			}
		}
		if bits != 3 {
			t.Errorf("%s: %q has the ranges %+v", format, got, stringRanges(got))
		}
	}
}
