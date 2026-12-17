// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"context"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// sources gives a letter to each source of a test.
type sources map[heapranges.Origin]byte

// add makes a source of the request of ctx with the given text, and gives it the letter.
func (s sources) add(ctx context.Context, t *testing.T, letter byte, name, text string) string {
	t.Helper()
	value, origin := sourceValue(ctx, t, name, text)
	s[origin&^sensitiveBit] = letter
	return value
}

// mask gives 1 character for each byte of text: "." for a clean byte, the letter of its source, "?" for the
// unknown origin, and "#" for another origin. A byte with the sensitive bit has its letter in lower case.
func (s sources) mask(text string) string {
	result := []byte(strings.Repeat(".", len(text)))
	for _, r := range stringRanges(text) {
		letter, found := s[r.Origin&^sensitiveBit]
		switch {
		case r.Flags&1 != 0 || r.Origin&(1<<40-1) == 0:
			letter = '?'
		case !found:
			letter = '#'
		case r.Origin&sensitiveBit != 0:
			letter += 'a' - 'A'
		}
		for i := r.Off; i < r.Off+r.Len; i++ {
			result[i] = letter
		}
	}
	return string(result)
}

// labelledText returns a string with the given text, which has the origin on all its bytes. A source of a request
// cannot have a value of this size.
func labelledText(t *testing.T, text string, origin heapranges.Origin) string {
	t.Helper()
	value := []byte(text)
	kept = append(kept, value)
	if !heapranges.Set(bytesData(value), uintptr(len(value)), origin, heapranges.Immutable) {
		t.Fatal("cannot label the value")
	}
	return bytesText(value)
}

// otherRequest starts a second request on another goroutine, and returns a source value of that request. The
// request ends when the test ends.
func otherRequest(t *testing.T, text string) string {
	t.Helper()
	value, done := make(chan string), make(chan struct{})
	go func() {
		ctx, _, finish := sampledRequest(t)
		defer finish()
		made, _ := sourceValue(ctx, t, "other", text)
		value <- made
		<-done
	}()
	t.Cleanup(func() { close(done) })
	return <-value
}

func TestStrconvQuote(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer finish()
	if !knobs.StrconvReady() {
		t.Fatal("the strconv wrappers are off")
	}
	quoted := ".AAAAA......BBBBB."
	ascii := "." + repeat("A", 9) + "......" + repeat("B", 11) + "."
	// A no-break space is a graphic character that is not a printable one. Its source has the mask #.
	space, _ := sourceValue(f.ctx, t, "c", "x\u00a0y")
	check := func(name, got, text, mask string) {
		t.Helper()
		if got != text {
			t.Errorf("%s: text %q, want %q", name, got, text)
		} else if found := f.mask(got); found != mask {
			t.Errorf("%s: %q has the mask\n%s, want\n%s", name, got, found, mask)
		}
	}
	check("Quote", strconv.Quote(f.value), `"a\"é\n\x00😀z"`, quoted)
	check("QuoteToASCII", strconv.QuoteToASCII(f.value), `"a\"\`+`u00e9\n\x00\U0001f600z"`, ascii)
	check("QuoteToGraphic", strconv.QuoteToGraphic(f.value), `"a\"é\n\x00😀z"`, quoted)
	check("Quote of a graphic character", strconv.Quote(space), `"x\`+`u00a0y"`, "."+repeat("#", 8)+".")
	check("QuoteToGraphic of a graphic character", strconv.QuoteToGraphic(space), "\"x\u00a0y\"", ".####.")
	check("Quote of a clean value", strconv.Quote("clean \"text\""), `"clean \"text\""`, repeat(".", 16))

	// A slice with no free room moves: the content keeps its ranges in the new array.
	prefix := []byte(f.last + "|")
	check("AppendQuote", string(strconv.AppendQuote(prefix[:len(prefix):len(prefix)], f.value)), f.last+`|"a\"é\n\x00😀z"`, "BBBBB."+quoted)
	check("AppendQuoteToASCII", string(strconv.AppendQuoteToASCII(prefix[:len(prefix):len(prefix)], f.value)),
		f.last+`|"a\"\`+`u00e9\n\x00\U0001f600z"`, "BBBBB."+ascii)
	check("AppendQuoteToGraphic", string(strconv.AppendQuoteToGraphic(nil, space)), "\"x\u00a0y\"", ".####.")
	// A slice with free room does not move: the quoted text replaces the ranges of the bytes that it overwrites.
	filled := ""
	for range 8 {
		filled += f.last
	}
	room := []byte(filled)
	check("AppendQuote in place", bytesText(strconv.AppendQuote(room[:5], f.first)), f.last+`"a\"é"`, "BBBBB.AAAAA.")
	check("AppendQuote in place, the bytes after the text", bytesText(room[12:20]), filled[12:20], "BBBBBBBB")
	check("AppendQuote of a clean value in place", bytesText(strconv.AppendQuote(room[:25], "clean")), f.last+`"a\"é"`+filled[12:25]+`"clean"`,
		"BBBBB.AAAAA."+repeat("B", 13)+repeat(".", 7))

	// A slice with free room for a part of the quoted text: strconv writes this part in the old array, then takes
	// a new array. The bytes that it wrote have the ranges of the quoted text in the 2 arrays, also when they are
	// equal to the bytes that they replace, and the other bytes of the old array keep their ranges.
	reused := []byte("x" + f.first[1:2] + f.first[:1])
	check("the array before the growth", bytesText(reused), `x"a`, ".AA")
	check("AppendQuote of a clean value that grows after a write", bytesText(strconv.AppendQuote(reused[:1:3], "a")), `x"a"`, "....")
	check("the old array after the growth", bytesText(reused), `x"a`, "...")
	reused = []byte("x" + f.first[1:2] + f.first[:1])
	check("AppendQuote of a tainted value that grows after a write", bytesText(strconv.AppendQuote(reused[:1:3], f.last[4:])), `x"z"`, "..B.")
	check("the old array after the growth, with a tainted value", bytesText(reused), `x"z`, "..B")
	// The 2 bytes of the "é" do not fit in the last free byte: strconv does not write this byte.
	reused = []byte("x" + f.last)
	check("AppendQuote that grows before a rune", bytesText(strconv.AppendQuoteToGraphic(reused[:1:4], "aé")), `x"aé"`, repeat(".", 6))
	check("the old array, with a byte that strconv did not write", bytesText(reused), `x"a`+f.last[2:], "...BBB")
	reused = []byte(f.last)
	check("AppendQuoteToASCII into an empty slice that grows after a write", bytesText(strconv.AppendQuoteToASCII(reused[:0:3], "ab")), `"ab"`, "....")
	check("the old array of the empty slice", bytesText(reused), `"ab`+f.last[3:], "...BB")

	// A value longer than the scan budget: the output of the bytes after the budget has the unknown origin.
	long := labelledText(t, strings.Repeat("0123456789abcdef", 5000), f.b)
	got := strconv.Quote(long)
	if mask := f.mask(got); got != `"`+long+`"` || mask != "."+repeat("B", 64<<10)+repeat("?", len(long)-64<<10+1) {
		t.Errorf("Quote of %d bytes: mask %s...%s", len(long), mask[:8], mask[len(mask)-8:])
	}

	done := make(chan string)
	go func() { done <- strconv.Quote(f.value) }()
	if got := <-done; f.mask(got) != quoted {
		t.Errorf("goroutine with no request: mask %s", f.mask(got))
	}
}

func TestStrconvUnquote(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	ctx, _, finish := sampledRequest(t)
	defer finish()
	from := sources{}
	// The escape of the "é" has its first 4 bytes in P and its last 2 bytes in Q.
	p, q := from.add(ctx, t, 'P', "p", `x\t\u00`), from.add(ctx, t, 'Q', "q", `e9\x41\"😀z`)
	secret := from.add(ctx, t, 'S', "password", `e9s`)
	foreign := otherRequest(t, `e9f`)
	for _, tc := range []struct {
		name, in, text, mask string
	}{
		{"escapes", `"` + p + q + `"`, "x\té\x41\"😀z", "PPPPQQQQQQQ"},
		{"a clean part", `"` + p + `41-\n-` + q + `"`, "x\tA-\n-e9\x41\"😀z", "PPP...QQQQQQQQQ"},
		{"a character literal", `'\u00` + q[:2] + `'`, "é", "QQ"},
		{"a tainted character literal", `'` + p[3:] + q[:2] + `'`, "é", "PP"},
		{"a raw string with carriage returns", "`" + p + "\r\r" + q + "\r`", p + q, repeat("P", 7) + repeat("Q", 13)},
		{"a sensitive contributor", `"` + p + secret + `"`, "x\tés", "PPpps"},
		{"a contributor of another request", `"` + p + foreign + `"`, "x\téf", "PP??#"},
	} {
		in := tc.in
		got, err := strconv.Unquote(in)
		if err != nil || got != tc.text {
			t.Errorf("%s: %q, %v, want %q", tc.name, got, err, tc.text)
			continue
		}
		if mask := from.mask(got); mask != tc.mask {
			t.Errorf("%s: %q has the mask %s, want %s", tc.name, got, mask, tc.mask)
		}
	}

	// A text with no escape gives a part of the input: its ranges do not change.
	in := `"` + q[8:] + p[:1] + `"`
	before := stringRanges(in)
	got, err := strconv.Unquote(in)
	if err != nil || stringData(got) != stringData(in[1:]) || from.mask(got) != "QQQQQP" || !reflect.DeepEqual(stringRanges(in), before) {
		t.Errorf("no escape: %q (%v) has the mask %s, and the input has the ranges %+v, want %+v", got, err, from.mask(got), stringRanges(in), before)
	}
	if got, err := strconv.Unquote(`"clean\ttext"`); err != nil || len(stringRanges(got)) != 0 {
		t.Errorf("clean text: %q (%v) has the ranges %+v", got, err, stringRanges(got))
	}
	if got, err := strconv.Unquote(`"` + p + `"`); err == nil || got != "" {
		t.Errorf("a wrong escape gives %q, %v", got, err)
	}
	if prefix, err := strconv.QuotedPrefix(`"` + p[:3] + `" and more`); err != nil || from.mask(prefix) != ".PPP." {
		t.Errorf("QuotedPrefix: %q (%v) has the mask %s", prefix, err, from.mask(prefix))
	}
}

// scratchLabel is a Formatter that puts a range on the scratch array of the printer that formats it, and records
// where this array is. The fmt.State of a Formatter is the printer.
type scratchLabel struct {
	origin   heapranges.Origin
	scratch  *unsafe.Pointer
	size     *uintptr
	labelled *bool
}

func (l scratchLabel) Format(state fmt.State, _ rune) {
	array := reflect.ValueOf(state).Elem().FieldByName("fmt").FieldByName("intbuf")
	*l.scratch, *l.size = array.Addr().UnsafePointer(), array.Type().Size()
	*l.labelled = heapranges.Set(*l.scratch, *l.size, l.origin, heapranges.Exposed) && heapranges.Any(*l.scratch, *l.size)
}

// TestQuoteThenNumberIsClean checks that the digits of a number have no range when fmt formats the number after
// a quoted value: fmt quotes the value in the array where it later writes the digits.
func TestQuoteThenNumberIsClean(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer finish()
	if !knobs.StrconvReady() || !knobs.FmtReady() {
		t.Fatal("the wrappers are off")
	}
	// A printer whose scratch array has ranges when fmt releases it: the same array has no range after the
	// release. The next format that gets this printer writes its digits there.
	var (
		scratch  unsafe.Pointer
		size     uintptr
		labelled bool
	)
	_ = fmt.Sprint(scratchLabel{origin: f.b, scratch: &scratch, size: &size, labelled: &labelled})
	if !labelled {
		t.Fatal("cannot put a range on the scratch array of the printer")
	}
	if ranges := heapranges.Ranges(scratch, size, nil); len(ranges) != 0 {
		t.Fatalf("the scratch array of a released printer has the ranges %+v", ranges)
	}

	const number = 1234567890123456789
	digits := repeat(".", 19)
	// The quoted text fills the array of fmt, up to the place of the digits.
	value, _ := sourceValue(f.ctx, t, "c", strings.Repeat("0123456789abcdef", 4))
	for round := range 50 {
		got := fmt.Sprintf("%q|%d", value, number)
		if want := "." + repeat("#", 64) + ".." + digits; f.mask(got) != want {
			t.Fatalf("round %d: %q has the mask\n%s, want\n%s", round, got, f.mask(got), want)
		}
		// The next format can get the same printer from the pool of fmt.
		if got := fmt.Sprintf("%d|%x|%o", number, number, number); len(stringRanges(got)) != 0 {
			t.Fatalf("round %d: %q has the ranges %+v", round, got, stringRanges(got))
		}
		if got := fmt.Sprintf("%+q|%20d|%s", value, number, f.last); f.mask(got) != "."+repeat("#", 64)+"..."+digits+".BBBBB" {
			t.Fatalf("round %d: %q has the mask %s", round, got, f.mask(got))
		}
	}
}

func TestStrconvStartChecks(t *testing.T) {
	hooks := []string{"quoteWith", "unquote", "AppendQuote", "AppendQuoteToASCII", "AppendQuoteToGraphic"}
	const minor = "strconv taint propagation disabled: unsupported Go version go1.25.0"
	if !runChild(t) {
		for _, hook := range hooks {
			if logged := "strconv taint propagation disabled: self-test: the hook of " + hook + " does not work"; strings.Count(childOutput, logged) != 1 {
				t.Errorf("the child logged %q %d times:\n%s", logged, strings.Count(childOutput, logged), childOutput)
			}
		}
		if strings.Count(childOutput, minor) != 1 {
			t.Errorf("the child logged %q %d times:\n%s", minor, strings.Count(childOutput, minor), childOutput)
		}
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer finish()
	for _, failure := range append(hooks, "minor") {
		failures := telemetry.HeapTaintProbeFailures.Load()
		knobs.RestartStrconv(failure)
		if knobs.StrconvReady() || telemetry.HeapTaintProbeFailures.Load() != failures+1 {
			t.Errorf("%s: ready %v, %d failures counted", failure, knobs.StrconvReady(), telemetry.HeapTaintProbeFailures.Load()-failures)
		}
		quoted := strconv.Quote(f.value)
		unquoted, err := strconv.Unquote(`"` + f.last + `\n"`)
		if quoted != `"a\"é\n\x00😀z"` || len(stringRanges(quoted)) != 0 || err != nil || unquoted != f.last+"\n" || len(stringRanges(unquoted)) != 0 {
			t.Errorf("%s: with the wrappers off, %q has the ranges %+v, and %q (%v) has the ranges %+v", failure, quoted, stringRanges(quoted), unquoted, err, stringRanges(unquoted))
		}
	}
	knobs.RestartStrconv("")
	if !knobs.StrconvReady() || f.mask(strconv.Quote(f.last)) != ".BBBBB." {
		t.Fatal("the strconv wrappers do not work after a start with no failure")
	}
}
