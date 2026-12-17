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

	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// plainReader gives its text with a copy that has no hook, in reads of at most size bytes.
type plainReader struct {
	text string
	size int
}

func (r *plainReader) Read(p []byte) (int, error) {
	if r.text == "" {
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), r.size)], r.text)
	r.text = r.text[n:]
	return n, nil
}

func TestBytesBufferCopies(t *testing.T) {
	if !runChild(t) {
		return
	}
	f, finish := textFixture(t)
	defer finish()
	check := f.checker(t)
	const value = "AAAA..BBBBB"
	raw := []byte(f.value)

	var b bytes.Buffer
	b.Write(raw)
	b.WriteByte('|')
	b.WriteString(f.last)
	b.WriteRune('é')
	b.WriteString("clean")
	check("Buffer", bytesText(b.Bytes()), f.value+"|"+f.last+"éclean", value+".BBBBB.......")
	check("Buffer.String", b.String(), f.value+"|"+f.last+"éclean", value+".BBBBB.......")
	// The buffer moves its content to a new array.
	b.Grow(100000)
	b.Write(raw[:4])
	check("Buffer after Grow", bytesText(b.Bytes()), f.value+"|"+f.last+"éclean"+f.first, value+".BBBBB.......AAAA")
	// The buffer moves its unread content to the start of its array: the 2 parts overlap.
	var slid bytes.Buffer
	slid.Grow(64)
	slid.WriteString(strings.Repeat("0", 44))
	slid.Write(raw)
	slid.WriteString(f.last)
	slid.Next(46)
	slid.WriteString("0123456789")
	if got := cap(slid.Bytes()); got != 64 {
		t.Fatalf("the buffer did not move its content to the start of its array: the capacity is %d", got)
	}
	check("Buffer after a move in its array", bytesText(slid.Bytes()), "é\n\x00"+f.last+f.last+"0123456789", "AA..BBBBBBBBBB"+repeat(".", 10))
	// A write of clean bytes removes the ranges of the bytes that it replaces.
	b.Reset()
	b.WriteString("a clean text that is longer")
	check("clean write after Reset", bytesText(b.Bytes()), "a clean text that is longer", repeat(".", 27))
	b.Reset()
	b.Write(raw)
	b.Write(raw)
	b.Truncate(15)
	b.Write([]byte("clean"))
	check("clean write after Truncate", bytesText(b.Bytes()), f.value+f.first+"clean", value+"AAAA.....")
	// These writes copy no memory: only the Reset and Truncate hooks can remove the old ranges.
	b.Reset()
	b.Write(raw)
	b.Reset()
	for range raw {
		b.WriteByte('x')
	}
	check("single bytes after Reset", bytesText(b.Bytes()), strings.Repeat("x", 11), repeat(".", 11))
	b.Reset()
	b.Write(raw)
	b.Truncate(4)
	b.WriteRune('é')
	b.WriteByte('y')
	b.WriteByte('z')
	check("single bytes after Truncate", bytesText(b.Bytes()), f.first+"éyz", "AAAA....")
	// A buffer that is empty after a read starts again at the start of its array.
	b.Reset()
	b.Write(raw)
	b.Next(len(raw))
	for range raw {
		b.WriteByte('x')
	}
	check("single bytes after a full read", bytesText(b.Bytes()), strings.Repeat("x", 11), repeat(".", 11))

	// A reader writes into the free room of the buffer, with no hook.
	room := make([]byte, len(raw), 2048)
	bytes.NewBuffer(room[:0]).Write(raw)
	if f.mask(bytesText(room)) != value {
		t.Fatalf("the room has the mask %s", f.mask(bytesText(room)))
	}
	over := bytes.NewBuffer(room[:0])
	if n, err := over.ReadFrom(&plainReader{text: "plain text", size: 4}); n != 10 || err != nil {
		t.Fatalf("ReadFrom returns %d, %v", n, err)
	}
	check("ReadFrom over old ranges", bytesText(over.Bytes()), "plain text", repeat(".", 10))
	// A long read makes the buffer move its content several times.
	var long bytes.Buffer
	long.Write(raw)
	if n, err := long.ReadFrom(&plainReader{text: strings.Repeat("y", 5000), size: 700}); n != 5000 || err != nil {
		t.Fatalf("ReadFrom returns %d, %v", n, err)
	}
	long.WriteString(f.last)
	check("ReadFrom after a tainted write", bytesText(long.Bytes()), f.value+strings.Repeat("y", 5000)+f.last, value+repeat(".", 5000)+"BBBBB")

	// A goroutine with no request has no room for the copies of the bytes that keep an origin in memory that the
	// application can write: the bytes are tainted, with no origin. A clean write leaves nothing.
	done := make(chan [2]string)
	go func() {
		var tainted, clean bytes.Buffer
		tainted.WriteString("<")
		tainted.Write(raw[6:])
		clean.WriteString("a clean text")
		done <- [2]string{tainted.String(), clean.String()}
	}()
	if got := <-done; f.mask(got[0]) != ".?????" || f.mask(got[1]) != repeat(".", 12) {
		t.Errorf("goroutine with no request: masks %s and %s", f.mask(got[0]), f.mask(got[1]))
	}
	// The hooks do nothing on a call that panics in the original function.
	for name, call := range map[string]func(){
		"Truncate out of range": func() { b.Truncate(1 << 20) },
		"negative Truncate":     func() { b.Truncate(-1) },
		"nil Reset":             func() { (*bytes.Buffer)(nil).Reset() },
		"nil Write":             func() { (*bytes.Buffer)(nil).Write(raw) },
		"negative Repeat":       func() { bytes.Repeat(raw, -1) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			call()
		}()
	}
}

func TestBytesFunctionsCopies(t *testing.T) {
	if !runChild(t) {
		return
	}
	f, finish := textFixture(t)
	defer finish()
	check := f.checker(t)
	const value = "AAAA..BBBBB"
	raw, first, last := []byte(f.value), []byte(f.first), []byte(f.last)
	text := func(b []byte) string { return bytesText(b) }

	check("Join", text(bytes.Join([][]byte{first, []byte("clean"), raw}, last)), f.first+f.last+"clean"+f.last+f.value, "AAAABBBBB.....BBBBB"+value)
	check("Join of 1 element", text(bytes.Join([][]byte{raw}, last)), f.value, value)
	check("Join with a clean separator", text(bytes.Join([][]byte{last, nil, first}, []byte(", "))), f.last+", , "+f.first, "BBBBB....AAAA")
	check("Join of clean elements", text(bytes.Join([][]byte{[]byte("a"), []byte("b")}, []byte("-"))), "a-b", "...")
	check("Join of no element", text(bytes.Join(nil, last)), "", "")
	check("Repeat", text(bytes.Repeat(raw, 3)), f.value+f.value+f.value, repeat(value, 3))
	// Past 8 KiB, the function copies the result in chunks. Each copy has its range, and a value keeps at most 64
	// ranges: the rest is tainted, with no origin.
	chunks := text(bytes.Repeat(last, 4000))
	if mask := f.mask(chunks); chunks != strings.Repeat(f.last, 4000) || !strings.HasPrefix(mask, repeat("B", 300)) || strings.Trim(mask, "B?") != "" {
		t.Errorf("Repeat in chunks: %d bytes, %d with the origin and %d with no origin", len(chunks), strings.Count(mask, "B"), strings.Count(mask, "?"))
	}
	check("Repeat of 1", text(bytes.Repeat(raw, 1)), f.value, value)
	check("Repeat of 0", text(bytes.Repeat(raw, 0)), "", "")
	check("Repeat of clean bytes", text(bytes.Repeat([]byte("ab"), 4)), "abababab", repeat(".", 8))

	for _, tc := range []struct {
		name          string
		s, old, new   []byte
		n             int
		text, mask    string
		sameAsStrings bool
	}{
		{"1 match", raw, []byte("\n"), last, 1, f.first + f.last + "\x00" + f.last, "AAAABBBBB.BBBBB", true},
		{"all matches", bytes.Repeat(raw, 2), []byte("\x00"), []byte("--"), -1,
			f.first + "\n--" + f.last + f.first + "\n--" + f.last, "AAAA...BBBBBAAAA...BBBBB", true},
		{"no match", raw, []byte("none"), last, -1, f.value, value, true},
		{"no replacement asked", raw, []byte("\n"), last, 0, f.value, value, true},
		{"fewer matches than asked", raw, []byte("\""), []byte("''"), 5, "a''é\n\x00" + f.last, "A..AA..BBBBB", false},
		{"tainted new value in clean bytes", []byte("a-b-c"), []byte("-"), last, -1, "a" + f.last + "b" + f.last + "c", ".BBBBB.BBBBB.", true},
		{"tainted match removed", raw, first, nil, -1, "\n\x00" + f.last, "..BBBBB", true},
		{"empty old value", last, nil, []byte("-"), -1, "-😀-z-", ".BBBB.B.", true},
		{"empty old value, 2 replacements", last, nil, first, 2, f.first + "😀" + f.first + "z", "AAAABBBBAAAAB", true},
		{"empty old value in no byte", nil, nil, last, -1, f.last, "BBBBB", true},
		{"match at both ends", bytes.Join([][]byte{last, first, last}, nil), last, []byte("."), -1, "." + f.first + ".", ".AAAA.", true},
		{"clean bytes", []byte("a clean text"), []byte(" "), []byte("_"), -1, "a_clean_text", repeat(".", 12), true},
	} {
		check("Replace, "+tc.name, text(bytes.Replace(tc.s, tc.old, tc.new, tc.n)), tc.text, tc.mask)
		if tc.n < 0 {
			check("ReplaceAll, "+tc.name, text(bytes.ReplaceAll(tc.s, tc.old, tc.new)), tc.text, tc.mask)
		}
		// strings.Replace builds the same result with a strings.Builder.
		if got := strings.Replace(string(tc.s), string(tc.old), string(tc.new), tc.n); tc.sameAsStrings {
			check("strings.Replace, "+tc.name, got, tc.text, tc.mask)
		} else if got != tc.text {
			t.Errorf("strings.Replace, %s: text %q, want %q", tc.name, got, tc.text)
		}
	}
	// An exact copy keeps no flag but the "exposed path" flag.
	for _, r := range stringRanges(text(bytes.Replace(raw, []byte("\n"), last, 1))) {
		if r.Flags&^exposedPath != 0 {
			t.Errorf("range %+v of a replaced output has a flag that is not the exposed path", r)
		}
	}
	// A goroutine with no request has no room for the copies of the bytes that keep an origin in memory that the
	// application can write: the result is tainted, with no origin.
	done := make(chan []byte)
	go func() {
		done <- bytes.Join([][]byte{bytes.Repeat(last, 2), bytes.ReplaceAll(first, []byte("a"), []byte("b"))}, []byte("|"))
	}()
	if got := <-done; f.mask(text(got)) != "??????????..???" {
		t.Errorf("goroutine with no request: mask %s", f.mask(text(got)))
	}
}

// TestLongInputsStopAtTheScanBudget checks that a mapped wrapper reads at most 64 KiB of its input again: the
// output of the later bytes has the unknown origin, and the text is the text of the original function.
func TestLongInputsStopAtTheScanBudget(t *testing.T) {
	if !runChild(t) {
		return
	}
	f, finish := textFixture(t)
	defer finish()
	const budget = 64 << 10
	// The mask of this source is #.
	short, _ := sourceValue(f.ctx, t, "c", "ab-")
	long := strings.Repeat(short, 30000)
	if f.mask(long) != repeat("#", len(long)) {
		t.Fatal("the long value is not tainted")
	}
	replace := func(r rune) rune {
		if r == '-' {
			return '+'
		}
		return r
	}
	for _, tc := range []struct {
		name string
		call func() string
		want string
		// known is the number of output bytes that keep the origin of the input, or -1 when the input itself has
		// no room for its origin.
		known int
		// clean is the number of clean output bytes, or -1 when the output has more parts than a value has ranges.
		clean int
		// tail is the offset of the first output byte that comes from an input byte after the budget.
		tail int
	}{
		{"strings.ToUpper", func() string { return strings.ToUpper(long) }, strings.Repeat("AB-", 30000), budget, 0, budget + 3},
		{"strings.ToLower", func() string { return strings.ToLower(strings.Repeat("É", 20000) + long) }, strings.Repeat("é", 20000) + long, budget - 40000, 40000, budget + 3},
		{"strings.Map", func() string { return strings.Map(replace, strings.Repeat("ab", 40000)+long) }, strings.Repeat("ab", 40000) + strings.Repeat("ab+", 30000), 0, budget, budget + 3},
		{"bytes.ToUpper", func() string { return bytesText(bytes.ToUpper([]byte(long))) }, strings.Repeat("AB-", 30000), -1, 0, budget + 3},
		{"bytes.ReplaceAll", func() string { return bytesText(bytes.ReplaceAll([]byte(long), []byte("-"), []byte("+"))) }, strings.Repeat("ab+", 30000), -1, -1, budget + 3},
		// An empty old value matches before the first byte and after each byte: the output has 2 bytes for each
		// input byte.
		{"bytes.ReplaceAll with an empty old value", func() string { return bytesText(bytes.ReplaceAll([]byte(long), nil, []byte("+"))) },
			"+" + strings.Repeat("a+b+-+", 30000), -1, -1, 2*budget + 3},
	} {
		scanned := knobs.ScannedBytes()
		got := tc.call()
		if got != tc.want {
			t.Errorf("%s: the text is not the text of the original function", tc.name)
			continue
		}
		if read := knobs.ScannedBytes() - scanned; read == 0 || read > budget {
			t.Errorf("%s: the wrapper read %d bytes of its input again, want at most %d", tc.name, read, budget)
		}
		mask := f.mask(got)
		known, clean := strings.Count(mask, "#"), strings.Count(mask, ".")
		if (tc.known >= 0 && known != tc.known) || (tc.clean >= 0 && clean != tc.clean) || known+clean+strings.Count(mask, "?") != len(mask) {
			t.Errorf("%s: %d bytes with the origin of the input, %d clean bytes and %d unknown bytes, want %d and %d",
				tc.name, known, clean, strings.Count(mask, "?"), tc.known, tc.clean)
		}
		// The bytes after the budget are all unknown.
		if tail := mask[tc.tail:]; strings.Trim(tail, "?") != "" {
			t.Errorf("%s: the bytes after the budget are not all unknown", tc.name)
		}
	}
}
