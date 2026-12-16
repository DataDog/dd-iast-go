// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
)

// unhooked is a reader that copies its bytes with no range work, as a reader of the application does.
type unhooked struct {
	data []byte
	// size is the largest number of bytes of 1 read. 0 means no limit.
	size int
}

func (u *unhooked) Read(p []byte) (int, error) {
	if len(u.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), len(u.data))
	if u.size > 0 {
		n = min(n, u.size)
	}
	copy(p, u.data[:n])
	u.data = u.data[n:]
	return n, nil
}

// text returns n bytes of text with no line end.
func text(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = 'a' + byte(i%26)
	}
	return data
}

// readerCase is a fixture with a destination on the heap that has the ranges of an earlier use.
type readerCase struct {
	fixture
	t *testing.T
	// name is the scenario that runs.
	name string
	// observedOnly is true when the runtime trusts no label on memory that the application can write.
	observedOnly bool
}

// run runs a scenario on the goroutine of the test, which has the request.
func (c *readerCase) run(name string, scenario func(t *testing.T)) {
	c.name = name
	scenario(c.t)
}

// writable returns the mask that the runtime gives for memory that the application can write: with no
// snapshot, a label on such memory has the unknown origin.
func (c *readerCase) writable(mask string) string {
	if !c.observedOnly {
		return mask
	}
	return strings.NewReplacer("A", "?", "B", "?").Replace(mask)
}

// labelled returns a reader that gives data in reads of the given sizes, and labels the bytes of each read with
// the source B, as the hook of a request body does. A negative size gives clean bytes, and 0 fills the
// destination.
func (c *readerCase) labelled(data []byte, sizes ...int) *scripted {
	s := &scripted{data: data, label: c.b, repeat: read{size: -1}}
	for _, size := range sizes {
		switch {
		case size < 0:
			s.reads = append(s.reads, read{size: -size, clean: true})
		case size == 0:
			s.reads = append(s.reads, read{size: -1})
		default:
			s.reads = append(s.reads, read{size: size})
		}
	}
	return s
}

// stale returns n bytes on the heap that have the label of the source A, as a buffer that was used before.
func (c *readerCase) stale(n int) []byte {
	c.t.Helper()
	// An object of 16 bytes or less is in the tiny allocator, and cannot have a label.
	p := make([]byte, n, max(n, 32))
	kept = append(kept, p)
	if heapranges.SetLabel(bytesData(p), uintptr(n), c.a, heapranges.Exposed) != heapranges.SetComplete {
		c.t.Fatal("cannot label the destination")
	}
	if got := c.mask(bytesText(p)); got != c.writable(repeat("A", n)) {
		c.t.Fatalf("%s: the destination has the mask %s", c.name, got)
	}
	return p
}

// expect checks the mask of b: 1 character for each byte (see fixture.mask).
func (c *readerCase) expect(what string, b []byte, want string) {
	c.t.Helper()
	if got, want := c.mask(bytesText(b)), c.writable(want); got != want {
		c.t.Errorf("%s: %s: mask %s, want %s", c.name, what, got, want)
	}
}

// bothTrustRules runs the check with the snapshots of the product, then with the labels of writable memory
// trusted only when every write was observed. The wrappers put the ranges on the same bytes with both rules.
func bothTrustRules(t *testing.T, check func(c *readerCase)) {
	t.Helper()
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	if !testcontrol.Available() {
		t.Fatal("the test controls of the woven runtime are not available")
	}
	defer testcontrol.ObservedWritesOnly(false)
	for _, observedOnly := range []bool{false, true} {
		testcontrol.ObservedWritesOnly(false)
		f, finish := newFixture(t)
		testcontrol.ObservedWritesOnly(observedOnly)
		check(&readerCase{fixture: f, t: t, observedOnly: observedOnly})
		finish()
	}
}

func TestBufioRanges(t *testing.T) {
	bothTrustRules(t, func(c *readerCase) {
		c.run("refill, short reads and clean bytes over tainted bytes", func(t *testing.T) {
			reader := bufio.NewReaderSize(c.labelled(text(40), 6, -6, 5), 16)
			p := c.stale(8)
			n, err := reader.Read(p[:4])
			if n != 4 || err != nil || string(p[:4]) != "abcd" {
				t.Fatalf("first read: %d %v %q", n, err, p[:4])
			}
			c.expect("a read that fills the buffer", p, "BBBBAAAA")
			if n, _ = reader.Read(p); n != 2 {
				t.Fatalf("second read: %d bytes", n)
			}
			c.expect("a read of the last buffered bytes", p, "BBBBAAAA")
			if n, _ = reader.Read(p); n != 6 || string(p[:6]) != "ghijkl" {
				t.Fatalf("third read: %d bytes %q", n, p[:6])
			}
			c.expect("clean bytes over tainted bytes", p, "......AA")
			if n, _ = reader.Read(p[:3]); n != 3 {
				t.Fatalf("fourth read: %d bytes", n)
			}
			c.expect("tainted bytes over clean bytes", p, "BBB...AA")
		})

		c.run("slide with unread bytes", func(t *testing.T) {
			data := text(40)
			data[12], data[25] = '\n', '\n'
			reader := bufio.NewReaderSize(c.labelled(data, 10, -4, 6), 16)
			p := c.stale(3)
			if n, _ := reader.Read(p); n != 3 {
				t.Fatalf("first read: %d bytes", n)
			}
			peeked, err := reader.Peek(9)
			if err != nil || string(peeked) != "defghijkl" {
				t.Fatalf("peek: %q %v", peeked, err)
			}
			c.expect("the unread bytes at the start of the buffer, then clean bytes", peeked[:11], "BBBBBBB....")
			peeked, err = reader.Peek(13)
			if err != nil || len(peeked) != 13 {
				t.Fatalf("second peek: %q %v", peeked, err)
			}
			c.expect("a fill with no slide", peeked[:16], "BBBBBBB....BBBBB")
			line, prefix, err := reader.ReadLine()
			if err != nil || prefix || string(line) != "defghijkl" {
				t.Fatalf("line: %q %v %v", line, prefix, err)
			}
			c.expect("a line of the buffer", line, "BBBBBBB..")
			rest, err := reader.ReadBytes('\n')
			if err != nil || !bytes.Equal(rest, data[13:26]) {
				t.Fatalf("rest: %q %v", rest, err)
			}
			c.expect("a result that is a copy of the buffer after a slide", rest, "."+repeat("B", 12))
		})

		c.run("direct read", func(t *testing.T) {
			// The destination has 2 old ranges: the bytes 0 to 12, and the bytes 20 to 32. A read of 10 bytes
			// writes a part of the first one: the rest of that range has the unknown origin, because the saved
			// range is checked as 1 piece against bytes that changed. The second range keeps its source.
			tail := "??" + repeat(".", 8) + repeat("A", 12)
			for _, mode := range []struct {
				name   string
				reader func() io.Reader
				read   int
				want   string
			}{
				{"a source that labels its bytes", func() io.Reader { return c.labelled(text(10)) }, 10, repeat("B", 10) + tail},
				{"a source that gives clean bytes", func() io.Reader { return c.labelled(text(10), -10) }, 10, repeat(".", 10) + tail},
				{"an inner reader with no hook", func() io.Reader { return &unhooked{data: text(10)} }, 10, repeat(".", 10) + tail},
				{"a read of the whole destination", func() io.Reader { return c.labelled(text(40)) }, 32, repeat("B", 32)},
				{"a read of no byte", func() io.Reader { return c.labelled(nil) }, 0, repeat("A", 12) + repeat(".", 8) + repeat("A", 12)},
			} {
				reader := bufio.NewReaderSize(mode.reader(), 16)
				p := c.stale(32)
				heapranges.Clear(bytesData(p[12:]), 8)
				n, _ := reader.Read(p)
				if n != mode.read || !bytes.Equal(p[:n], text(n)) {
					t.Fatalf("%s: %d bytes %q", mode.name, n, p[:n])
				}
				c.expect(mode.name, p, mode.want)
			}
			// A destination with no range gets only the ranges of the source.
			reader := bufio.NewReaderSize(c.labelled(text(10)), 16)
			p := make([]byte, 32)
			kept = append(kept, p)
			if n, _ := reader.Read(p); n != 10 {
				t.Fatalf("read into a destination with no range: %d bytes", n)
			}
			c.expect("a destination with no range", p, repeat("B", 10)+repeat(".", 22))
		})

		c.run("an inner reader with no hook overwrites labelled bytes", func(t *testing.T) {
			reader := bufio.NewReaderSize(io.MultiReader(c.labelled(text(16)), &unhooked{data: text(64), size: 10}), 16)
			p := c.stale(10)
			if n, _ := reader.Read(p); n != 10 {
				t.Fatalf("first read: %d bytes", n)
			}
			c.expect("the first read", p, repeat("B", 10))
			// The buffer has 6 unread bytes. The fill reads no byte at the end of the first reader, then 10 bytes
			// of the second one, over bytes that had a label.
			peeked, err := reader.Peek(8)
			if err != nil || string(peeked) != "klmnopab" {
				t.Fatalf("peek: %q %v", peeked, err)
			}
			c.expect("unread bytes, then bytes of the reader with no hook", peeked[:16], "BBBBBB..........")
			if n, _ := reader.Read(p[:9]); n != 9 {
				t.Fatalf("second read: %d bytes", n)
			}
			c.expect("a copy of both parts", p, "BBBBBB...B")
			q := c.stale(4)
			if _, err := reader.Discard(reader.Buffered()); err != nil {
				t.Fatal(err)
			}
			// The buffer is empty, and its bytes still have the labels of the first read.
			if n, _ := reader.Read(q); n != 4 {
				t.Fatalf("read after the buffer is empty: %d bytes", n)
			}
			c.expect("a refill from the reader with no hook", q, "....")
		})

		c.run("a result longer than the buffer", func(t *testing.T) {
			data := text(60)
			data[9], data[49] = '\n', '\n'
			reader := bufio.NewReaderSize(c.labelled(data), 16)
			short, err := reader.ReadBytes('\n')
			if err != nil || len(short) != 10 {
				t.Fatalf("short line: %q %v", short, err)
			}
			c.expect("a line that was in the buffer", short, repeat("B", 10))
			long, err := reader.ReadBytes('\n')
			if err != nil || !bytes.Equal(long, data[10:50]) {
				t.Fatalf("long line: %q %v", long, err)
			}
			// The line has 40 bytes: 2 buffers of 16 bytes whose content is gone, then the 8 bytes of the buffer.
			c.expect("a line longer than the buffer", long, repeat(".", 32)+repeat("B", 8))
			last, err := reader.ReadBytes('\n')
			if !errors.Is(err, io.EOF) || len(last) != 10 {
				t.Fatalf("last line: %q %v", last, err)
			}
			c.expect("a result with no line end", last, repeat("B", 10))
		})

		c.run("a byte that is unread after a direct read", func(t *testing.T) {
			// The second reader gives clean bytes, and its last byte is equal to the last byte of the first one.
			clean := append(text(31), text(16)[15])
			reader := bufio.NewReaderSize(io.MultiReader(c.labelled(text(16)), &unhooked{data: clean}), 16)
			p := make([]byte, 32)
			kept = append(kept, p)
			for range 2 {
				if n, _ := reader.Read(p[:8]); n != 8 {
					t.Fatalf("read of a half of the buffer: %d bytes", n)
				}
			}
			c.expect("the last bytes of the buffer", p[:8], repeat("B", 8))
			// The buffer has no unread byte, and its bytes have the labels of the first reader. This read goes to
			// the destination, not to the buffer.
			if n, _ := reader.Read(p); n != 32 || !bytes.Equal(p, clean) {
				t.Fatalf("direct read: %d bytes %q", n, p)
			}
			c.expect("a direct read of clean bytes", p, repeat(".", 32))
			// UnreadByte writes the last byte of the direct read in the buffer, where an equal byte had a label.
			if err := reader.UnreadByte(); err != nil {
				t.Fatal(err)
			}
			again := make([]byte, 1, 32)
			kept = append(kept, again)
			if n, _ := reader.Read(again); n != 1 || again[0] != clean[31] {
				t.Fatalf("read of the unread byte: %d bytes %q", n, again)
			}
			c.expect("the unread byte of a clean read", again, ".")
		})

		c.run("reset", func(t *testing.T) {
			reader := bufio.NewReaderSize(c.labelled(text(32)), 16)
			p := c.stale(4)
			if n, _ := reader.Read(p); n != 4 {
				t.Fatalf("first read: %d bytes", n)
			}
			c.expect("before the reset", p, "BBBB")
			reader.Reset(&unhooked{data: text(32)})
			if n, _ := reader.Read(p); n != 4 {
				t.Fatalf("read after the reset: %d bytes", n)
			}
			c.expect("a read after the reset", p, "....")
			peeked, _ := reader.Peek(12)
			c.expect("the buffer after the reset", peeked[:12], repeat(".", 12))
		})
	})
}

func TestReaderRanges(t *testing.T) {
	bothTrustRules(t, func(c *readerCase) {
		t, f := c.t, c.fixture
		// The content is the 2 sources of the fixture with clean bytes between them: its mask is AAAA..BBBBB.
		content := []byte(f.value)
		kept = append(kept, content)
		if got := f.mask(bytesText(content)); got != c.writable("AAAA..BBBBB") {
			t.Fatalf("the content has the mask %s", got)
		}
		clean := text(11)
		for _, reader := range []struct {
			name string
			open func(tainted bool) interface {
				io.Reader
				io.ReaderAt
			}
		}{
			{"bytes.Reader", func(tainted bool) interface {
				io.Reader
				io.ReaderAt
			} {
				if tainted {
					return bytes.NewReader(content)
				}
				return bytes.NewReader(clean)
			}},
			{"strings.Reader", func(tainted bool) interface {
				io.Reader
				io.ReaderAt
			} {
				if tainted {
					return strings.NewReader(f.value)
				}
				return strings.NewReader(string(clean))
			}},
		} {
			c.run(reader.name, func(t *testing.T) {
				r := reader.open(true)
				p := make([]byte, 16)
				kept = append(kept, p)
				if n, err := r.Read(p[:3]); n != 3 || err != nil {
					t.Fatalf("first read: %d %v", n, err)
				}
				c.expect("the first bytes", p, "AAA"+repeat(".", 13))
				if n, err := r.Read(p[3:]); n != 8 || err != nil || string(p[:11]) != f.value {
					t.Fatalf("second read: %d %v %q", n, err, p[:11])
				}
				c.expect("the rest, from the read offset", p, "AAAA..BBBBB.....")
				if n, err := r.Read(p); n != 0 || !errors.Is(err, io.EOF) {
					t.Fatalf("read at the end: %d %v", n, err)
				}
				c.expect("a read of no byte", p, "AAAA..BBBBB.....")
				if n, err := r.ReadAt(p[:4], 5); n != 4 || err != nil {
					t.Fatalf("read at an offset: %d %v", n, err)
				}
				c.expect("a read at an offset", p, ".BBB..BBBBB.....")
				if n, err := r.ReadAt(p[8:], 8); n != 3 || !errors.Is(err, io.EOF) {
					t.Fatalf("short read at an offset: %d %v", n, err)
				}
				c.expect("a short read at an offset", p, ".BBB..BBBBB.....")
				if n, err := r.ReadAt(p, -1); n != 0 || err == nil {
					t.Fatalf("read at a negative offset: %d %v", n, err)
				}
				c.expect("a read that fails", p, ".BBB..BBBBB.....")
				// A clean source clears the destination, only where it writes.
				if n, _ := reader.open(false).Read(p[2:9]); n != 7 {
					t.Fatalf("read of a clean source: %d bytes", n)
				}
				c.expect("a clean source over tainted bytes", p, ".B.......BB.....")
				if n, _ := reader.open(false).ReadAt(p[9:10], 2); n != 1 {
					t.Fatalf("read at an offset of a clean source: %d bytes", n)
				}
				c.expect("a clean source at an offset", p, ".B........B.....")
			})
		}
	})
}
