// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"unicode"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// textFixture starts a request with the value of the fixture, and checks that the wrappers of strings and
// bytes are on.
func textFixture(t *testing.T) (fixture, func()) {
	t.Helper()
	mock := mocktracer.Start()
	f, finish := newFixture(t)
	if !knobs.StringsReady() || !knobs.BytesReady() {
		t.Fatalf("the strings wrappers are on: %v, the bytes wrappers are on: %v", knobs.StringsReady(), knobs.BytesReady())
	}
	return f, func() {
		finish()
		mock.Stop()
	}
}

// checker compares a text and the mask of its ranges with the expected ones.
func (f fixture) checker(t *testing.T) func(name, got, text, mask string) {
	return func(name, got, text, mask string) {
		t.Helper()
		if got != text {
			t.Errorf("%s: text %q, want %q", name, got, text)
		} else if found := f.mask(got); found != mask {
			t.Errorf("%s: %q has the mask\n%s, want\n%s", name, got, found, mask)
		}
	}
}

func TestStringsBuilderCopies(t *testing.T) {
	if !runChild(t) {
		return
	}
	f, finish := textFixture(t)
	defer finish()
	check := f.checker(t)
	const value = "AAAA..BBBBB"

	var b strings.Builder
	b.WriteString(f.value)
	b.WriteByte('|')
	b.Write([]byte(f.last))
	b.WriteRune('é')
	b.WriteString("clean")
	b.WriteString(f.first)
	check("Builder", b.String(), f.value+"|"+f.last+"éclean"+f.first, value+".BBBBB.......AAAA")
	// The builder moves its content to a new array.
	b.Grow(100000)
	b.WriteString(f.last)
	check("Builder after Grow", b.String(), f.value+"|"+f.last+"éclean"+f.first+f.last, value+".BBBBB.......AAAABBBBB")
	// The same when an append moves it.
	var grown strings.Builder
	grown.WriteString(f.value)
	grown.WriteString(strings.Repeat("x", 100000))
	grown.WriteString(f.last)
	check("Builder after an append", grown.String(), f.value+strings.Repeat("x", 100000)+f.last, value+repeat(".", 100000)+"BBBBB")

	check("Join", strings.Join([]string{f.first, "clean", f.value}, f.last), f.first+f.last+"clean"+f.last+f.value, "AAAABBBBB.....BBBBB"+value)
	check("Join of 1 element", strings.Join([]string{f.value}, f.last), f.value, value)
	check("Join of clean elements", strings.Join([]string{"a", "b", "c"}, "-"), "a-b-c", ".....")
	check("Repeat", strings.Repeat(f.value, 3), f.value+f.value+f.value, repeat(value, 3))
	// Past 8 KiB, the function copies the result in chunks.
	check("Repeat in chunks", strings.Repeat(f.last, 4000), strings.Repeat(f.last, 4000), repeat("B", 20000))
	check("Repeat of 1", strings.Repeat(f.value, 1), f.value, value)
	check("Replace", strings.Replace(f.value, "\n", f.last, 1), f.first+f.last+"\x00"+f.last, "AAAABBBBB.BBBBB")
	check("ReplaceAll", strings.ReplaceAll(f.value+f.value, "\x00", "--"), f.first+"\n--"+f.last+f.first+"\n--"+f.last, "AAAA...BBBBBAAAA...BBBBB")
	check("ReplaceAll with no match", strings.ReplaceAll(f.value, "none", f.last), f.value, value)
	check("ReplaceAll of a tainted old value", strings.ReplaceAll("a-b-c", "-", f.last), "a"+f.last+"b"+f.last+"c", ".BBBBB.BBBBB.")
	check("ReplaceAll with an empty old value", strings.ReplaceAll(f.last, "", "-"), "-😀-z-", ".BBBB.B.")

	// A goroutine with no request keeps the origins, and a clean write leaves nothing.
	done := make(chan [2]string)
	go func() {
		var tainted, clean strings.Builder
		// 16 bytes: a smaller array can share its allocator block with exposed memory, and then keeps no origin.
		tainted.WriteString("a clean prefix: ")
		tainted.WriteString(f.last)
		clean.WriteString("a clean text")
		clean.Write([]byte(" with bytes"))
		done <- [2]string{tainted.String(), clean.String()}
	}()
	if got := <-done; f.mask(got[0]) != repeat(".", 16)+"BBBBB" || f.mask(got[1]) != repeat(".", 23) {
		t.Errorf("goroutine with no request: masks %s and %s", f.mask(got[0]), f.mask(got[1]))
	}
	// A copy of a string keeps no flag, except the "exposed path" flag of a buffer that grew.
	for _, r := range stringRanges(strings.Join([]string{f.first, f.last}, ",")) {
		if r.Flags&^exposedPath != 0 {
			t.Errorf("range %+v of a copy of a string has a flag that is not the exposed path", r)
		}
	}
}

func TestStringsCaseChanges(t *testing.T) {
	if !runChild(t) {
		return
	}
	f, finish := textFixture(t)
	defer finish()
	check := f.checker(t)
	// Other sources: their mask is #.
	ascii, _ := sourceValue(f.ctx, t, "c", "Tainted Text 42")
	upper, _ := sourceValue(f.ctx, t, "d", "ALREADY UPPER")
	dotless, _ := sourceValue(f.ctx, t, "e", "ıſ")
	kelvin, _ := sourceValue(f.ctx, t, "g", "K")
	for _, tc := range []struct {
		name       string
		input      string
		upper      bool
		text, mask string
	}{
		{"ASCII to upper", ascii, true, "TAINTED TEXT 42", repeat("#", 15)},
		{"ASCII to lower", ascii, false, "tainted text 42", repeat("#", 15)},
		{"ASCII with clean parts", "select " + ascii + " from", true, "SELECT TAINTED TEXT 42 FROM", repeat(".", 7) + repeat("#", 15) + repeat(".", 5)},
		{"2 sources to upper", f.value, true, "A\"É\n\x00😀Z", "AAAA..BBBBB"},
		{"2 sources to lower", strings.ToUpper(f.value), false, f.value, "AAAA..BBBBB"},
		// These runes have a shorter upper case form.
		{"shorter runes", dotless, true, "IS", "##"},
		{"shorter runes between 2 sources", f.last + "ſ" + f.first + dotless + "é", true, "😀ZSA\"ÉISÉ", "BBBBB.AAAA##.."},
		{"shorter rune to lower", "<" + kelvin + ">" + f.first, false, "<k>a\"é", ".#.AAAA"},
		// An invalid byte gives the 3 bytes of the replacement character.
		{"invalid byte", f.first + "\xff" + f.last + "é", true, "A\"É�😀ZÉ", "AAAA...BBBBB.."},
		{"tainted invalid byte", f.first + bytesText([]byte(f.last)[:2]) + "é", true, "A\"É��É", "AAAABBBBBB.."},
		{"clean ASCII", "clean text", true, "CLEAN TEXT", repeat(".", 10)},
		{"clean runes", "données", true, "DONNÉES", repeat(".", 8)},
	} {
		got := strings.ToLower(tc.input)
		if tc.upper {
			got = strings.ToUpper(tc.input)
		}
		check(tc.name, got, tc.text, tc.mask)
		raw := bytes.ToLower([]byte(tc.input))
		if tc.upper {
			raw = bytes.ToUpper([]byte(tc.input))
		}
		check(tc.name+", bytes", bytesText(raw), tc.text, tc.mask)
	}
	// A text that does not change is the input itself, with its ranges.
	if got := strings.ToUpper(upper); stringData(got) != stringData(upper) || f.mask(got) != repeat("#", 13) {
		t.Errorf("unchanged text: another value, or the mask %s", f.mask(got))
	}
	if got := strings.ToLower(f.first + "é"); f.mask(got) != "AAAA.." {
		t.Errorf("unchanged runes: mask %s", f.mask(got))
	}
	// bytes gives a copy of a text that does not change.
	check("unchanged bytes", bytesText(bytes.ToUpper([]byte(upper))), upper, repeat("#", 13))
	// The ranges of a case change have no mark, and no flag but the "exposed path" flag.
	for _, r := range append(stringRanges(strings.ToUpper(f.value)), stringRanges(bytesText(bytes.ToUpper([]byte(f.value))))...) {
		if r.Flags&^exposedPath != 0 || r.Marks != 0 {
			t.Errorf("range %+v of a case change has a mark, or a flag that is not the exposed path", r)
		}
	}
	// A goroutine with no request keeps the origins.
	done := make(chan string)
	go func() { done <- strings.ToUpper(f.value) }()
	if got := <-done; f.mask(got) != "AAAA..BBBBB" {
		t.Errorf("goroutine with no request: mask %s", f.mask(got))
	}
}

func TestStringsMapKeepsOnlyCopiedBytes(t *testing.T) {
	if !runChild(t) {
		return
	}
	f, finish := textFixture(t)
	defer finish()
	check := f.checker(t)
	identity := func(r rune) rune { return r }
	replace := func(from, to rune) func(rune) rune {
		return func(r rune) rune {
			if r == from {
				return to
			}
			return r
		}
	}
	// The result is the input itself: its ranges do not change.
	if got := strings.Map(identity, f.value); stringData(got) != stringData(f.value) || f.mask(got) != "AAAA..BBBBB" {
		t.Errorf("identity: another value, or the mask %s", f.mask(got))
	}
	// Go copies the bytes before the first change. Each later byte comes from the mapping function.
	check("change in the second source", strings.Map(replace('z', 'Z'), f.value), f.first+"\n\x00😀Z", "AAAA..BBBB?")
	check("change in the clean part", strings.Map(replace('\n', ' '), f.value), f.first+" \x00"+f.last, "AAAA???????")
	check("change at the start", strings.Map(replace('a', 'b'), f.value), "b\"é\n\x00"+f.last, repeat("?", 11))
	check("dropped rune", strings.Map(replace('"', -1), f.value), "aé\n\x00"+f.last, "A?????????")
	check("all runes dropped", strings.Map(func(rune) rune { return -1 }, f.value), "", "")
	check("invalid byte", strings.Map(identity, f.first+"\xff"+f.last), f.first+"�"+f.last, "AAAA????????")
	check("valid replacement character", strings.Map(replace('z', 'Z'), f.first+"�"+f.last), f.first+"�😀Z", "AAAA...BBBB?")
	// The function can return runes of another value: a clean input gives no clean byte from the function.
	secret := []rune("secret")
	next := 0
	leak := func(rune) rune {
		next++
		return secret[(next-1)%len(secret)]
	}
	check("clean input", strings.Map(leak, "xxxxxx"), "secret", repeat("?", 6))
	next = 0
	check("clean input with an equal start", strings.Map(leak, "sexxxx"), "secret", "..????")
	check("clean input, bytes", bytesText(bytes.Map(replace('x', 'y'), []byte("xxxxxx"))), "yyyyyy", repeat("?", 6))
	check("bytes", bytesText(bytes.Map(identity, []byte(f.value))), f.value, repeat("?", 11))
	check("bytes, all runes dropped", bytesText(bytes.Map(func(rune) rune { return -1 }, []byte(f.value))), "", "")
	// The deprecated title functions go through Map with a function of the package.
	//nolint:staticcheck // The test checks the result of a deprecated function that applications still call.
	check("Title", strings.Title(f.last+" "+"word"), "😀z Word", "BBBBB.????")
	// An unknown range is always redacted.
	for _, r := range stringRanges(strings.Map(replace('a', 'b'), f.value)) {
		if r.Origin&sensitiveBit == 0 {
			t.Errorf("range %+v of a mapped output is not sensitive", r)
		}
	}
	// The case functions replace the unknown ranges of the Map call that they make.
	check("ToUpper through Map", strings.ToUpper(f.value+"é"), "A\"É\n\x00😀ZÉ", "AAAA..BBBBB..")
	check("ToUpper through Map, clean", strings.ToUpper("é clean"), "É CLEAN", repeat(".", 8))
	check("special case", strings.ToUpperSpecial(unicode.TurkishCase, f.last+"i"), "😀Zİ", "BBBB???")
}

func TestMapCallbackRunsOnce(t *testing.T) {
	if !runChild(t) {
		return
	}
	f, finish := textFixture(t)
	defer finish()
	for _, input := range []string{f.value, f.first + "\xff" + f.last, "clean", "", strings.Repeat(f.value, 10000)} {
		var seen []rune
		record := func(r rune) rune {
			seen = append(seen, r)
			return unicode.ToUpper(r)
		}
		want := []rune(input)
		expected := strings.Map(unicode.ToUpper, strings.ToValidUTF8(input, "�"))
		for _, call := range []struct {
			name string
			run  func() string
		}{
			{"strings.Map", func() string { return strings.Map(record, input) }},
			{"bytes.Map", func() string { return string(bytes.Map(record, []byte(input))) }},
		} {
			seen = seen[:0]
			got := call.run()
			if got != expected {
				t.Errorf("%s of %d bytes: text %.40q, want %.40q", call.name, len(input), got, expected)
			}
			if len(seen) != len(want) {
				t.Errorf("%s of %d bytes: %d calls of the function, want %d", call.name, len(input), len(seen), len(want))
				continue
			}
			for i := range want {
				if seen[i] != want[i] {
					t.Errorf("%s of %d bytes: call %d got the rune %q, want %q", call.name, len(input), i, seen[i], want[i])
					break
				}
			}
		}
	}
}

func TestMapCallbackPanicReachesCaller(t *testing.T) {
	if !runChild(t) {
		return
	}
	f, finish := textFixture(t)
	defer finish()
	type failure struct{ at int }
	for _, call := range []struct {
		name string
		run  func(func(rune) rune)
	}{
		{"strings.Map", func(mapping func(rune) rune) { _ = strings.Map(mapping, f.value) }},
		{"bytes.Map", func(mapping func(rune) rune) { _ = bytes.Map(mapping, []byte(f.value)) }},
		{"strings.Title", func(mapping func(rune) rune) {
			_ = strings.Map(func(r rune) rune { return []rune(strings.Map(mapping, string(r)))[0] }, f.value)
		}},
	} {
		// The function panics at its first call, after a change, and at its last call.
		for _, at := range []int{1, 3, 7} {
			calls := 0
			mapping := func(r rune) rune {
				calls++
				if calls == at {
					panic(failure{at: at})
				}
				return unicode.ToUpper(r)
			}
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				call.run(mapping)
			}()
			if recovered != (failure{at: at}) || calls != at {
				t.Errorf("%s: recovered %v after %d calls, want %v after %d calls", call.name, recovered, calls, failure{at: at}, at)
			}
			// The next calls work as before the panic.
			if got := strings.Map(unicode.ToUpper, f.value); f.mask(got) != repeat("?", 11) {
				t.Errorf("%s: after the panic, strings.Map gives the mask %s", call.name, f.mask(got))
			}
			if got := strings.ToUpper(f.value); f.mask(got) != "AAAA..BBBBB" {
				t.Errorf("%s: after the panic, strings.ToUpper gives the mask %s", call.name, f.mask(got))
			}
		}
	}
	if !knobs.StringsReady() || !knobs.BytesReady() {
		t.Fatal("a panic of the mapping function turned the wrappers off")
	}
}

func TestReplacerOutputIsUnknown(t *testing.T) {
	if !runChild(t) {
		return
	}
	f, finish := textFixture(t)
	defer finish()
	check := f.checker(t)
	for _, tc := range []struct {
		name     string
		replacer *strings.Replacer
		text     string
	}{
		// Each replacer selects another algorithm of the package.
		{"1 string", strings.NewReplacer("\n", "<newline>"), f.first + "<newline>\x00" + f.last},
		{"bytes", strings.NewReplacer("a", "b", "z", "y"), "b\"é\n\x00😀y"},
		{"bytes to strings", strings.NewReplacer("a", "bb", "z", ""), "bb\"é\n\x00😀"},
		{"strings", strings.NewReplacer("a\"", "<quote>", "😀", f.first), "<quote>é\n\x00" + f.first + "z"},
	} {
		check(tc.name, tc.replacer.Replace(f.value), tc.text, repeat("?", len(tc.text)))
		var b strings.Builder
		b.WriteString(f.last)
		if n, err := tc.replacer.WriteString(&b, f.value); n != len(tc.text) || err != nil {
			t.Errorf("%s: WriteString returns %d, %v", tc.name, n, err)
		}
		check(tc.name+" to a builder", b.String(), f.last+tc.text, "BBBBB"+repeat("?", len(tc.text)))
		var buffer bytes.Buffer
		buffer.WriteString(f.last)
		if n, err := tc.replacer.WriteString(&buffer, f.value); n != len(tc.text) || err != nil {
			t.Errorf("%s: WriteString returns %d, %v", tc.name, n, err)
		}
		check(tc.name+" to a buffer", bytesText(buffer.Bytes()), f.last+tc.text, "BBBBB"+repeat("?", len(tc.text)))
	}
	none := strings.NewReplacer("none", "other")
	// A replacer that changes nothing gives its input, with its ranges.
	if got := none.Replace(f.value); stringData(got) != stringData(f.value) || f.mask(got) != "AAAA..BBBBB" {
		t.Errorf("no replacement: another value, or the mask %s", f.mask(got))
	}
	check("clean input", strings.NewReplacer("a", "bb").Replace("a clean text"), "bb clebbn text", repeat(".", 14))
	// A replacer that copies a tainted new value with a strings.Builder gives a result with ranges: they are
	// replaced. Another replacer copies it with no hook.
	check("tainted new value", strings.NewReplacer("--", f.last).Replace("a--b"), "a"+f.last+"b", repeat("?", 7))
	check("tainted new value, with no hook", strings.NewReplacer("-", f.last).Replace("a-b"), "a"+f.last+"b", repeat(".", 7))
	// The memory of another writer is not known: the hook does no range work, and the writer gets the text.
	for _, replacer := range []*strings.Replacer{strings.NewReplacer("\n", "<newline>"), strings.NewReplacer("a", "b", "z", "y"), strings.NewReplacer("a", "bb", "z", ""), none} {
		want := replacer.Replace(f.value)
		if n, err := replacer.WriteString(io.Discard, f.value); n != len(want) || err != nil {
			t.Errorf("WriteString to io.Discard returns %d, %v, want %d", n, err, len(want))
		}
		seen := &maskWriter{f: f}
		if n, err := replacer.WriteString(seen, f.value); n != len(want) || err != nil || len(seen.mask) != len(want) {
			t.Errorf("WriteString to a writer of the application returns %d, %v, and the writer got %d bytes, want %d", n, err, len(seen.mask), len(want))
		}
	}
}
