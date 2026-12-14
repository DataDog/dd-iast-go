// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"bytes"
	"math"
	"strconv"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// scanBudget is the number of input bytes that one call of a mapped wrapper reads again. The output of the
// bytes after the budget gets the unknown origin.
const scanBudget = 64 << 10

// scannedBytes counts the input bytes that the mapped wrappers read again.
var scannedBytes atomic.Uint64

// observeMap gets a copy of the segments of each group, for tests. The groups go to heapranges.Map with a
// direct call: a call through a variable would make the mapping, and the input of the transform, escape.
var observeMap func(offset uint32, size uint32, segments []heapranges.Segment)

// mapping builds the segments of one transformed output, in output order, and gives them to the range table in
// groups of at most heapranges.MaxSegments.
type mapping struct {
	dst   unsafe.Pointer
	size  uint32
	src   heapranges.Input
	kind  heapranges.Kind
	owner heapranges.Owner
	// sent is the number of output bytes that the earlier groups cover, and next the number that the segments
	// cover in total.
	sent, next uint32
	count      int
	// failed means that a segment did not fit in the output: the transform is not the expected one.
	failed bool
	list   [heapranges.MaxSegments]heapranges.Segment
	// other is the second input of a transform of 2 values. Its segments name it with the index 1.
	other heapranges.Input
}

// mappable reports whether a mapping can describe an output of size bytes made from srcLen input bytes. The
// caller then sets dst, size, src, kind and owner itself, with direct assignments: for the compiler, a pointer
// that a method stores in the mapping escapes to the heap.
func mappable(size, srcLen int) bool {
	return size > 0 && uint64(size) <= math.MaxUint32 && srcLen >= 0 && uint64(srcLen) <= math.MaxUint32
}

func (m *mapping) add(segment heapranges.Segment) {
	if m.failed || segment.DstLen == 0 {
		return
	}
	if segment.DstLen > m.size-m.next {
		m.failed = true
		return
	}
	if m.count == len(m.list) {
		m.flush()
	}
	segment.DstOff = m.next - m.sent
	m.list[m.count] = segment
	m.count++
	m.next += segment.DstLen
}

// constant adds n output bytes that no input byte made.
func (m *mapping) constant(n int) {
	if n <= 0 || m.failed {
		return
	}
	if uint64(n) > math.MaxUint32 {
		m.failed = true
		return
	}
	if m.count != 0 {
		last := &m.list[m.count-1]
		if last.Flags == 0 && last.SrcLen == 0 && uint32(n) <= m.size-m.next {
			last.DstLen += uint32(n)
			m.next += uint32(n)
			return
		}
	}
	m.add(heapranges.Segment{DstLen: uint32(n)})
}

// from adds n output bytes that the srcLen input bytes at srcOff made.
func (m *mapping) from(n, srcOff, srcLen int) {
	m.add(heapranges.Segment{DstLen: uint32(n), SrcOff: uint32(srcOff), SrcLen: uint32(srcLen)}) //nolint:gosec // start checked that the offsets fit.
}

// exact adds n output bytes that are a copy of the n bytes at srcOff of the input number src.
func (m *mapping) exact(n, src, srcOff int) {
	m.add(heapranges.Segment{DstLen: uint32(n), SrcOff: uint32(srcOff), SrcLen: uint32(n), Src: uint8(src), Flags: heapranges.SegmentExact}) //nolint:gosec // mappable checked that the offsets fit.
}

// aligned adds n output bytes that come, each one, from the input byte at the same place after srcOff. ranges
// are the ranges of the input, in the order of their offsets: the bytes of 1 range make 1 segment, so each
// output byte gets the origin of its input byte, and no mark.
func (m *mapping) aligned(n, srcOff int, ranges []heapranges.Range) {
	at, end := srcOff, srcOff+n
	for _, r := range ranges {
		from, to := max(int(r.Off), at), min(int(r.Off)+int(r.Len), end)
		if from >= to {
			continue
		}
		m.constant(from - at)
		m.from(to-from, from, to-from)
		at = to
	}
	m.constant(end - at)
}

func (m *mapping) flush() {
	if m.count == 0 {
		return
	}
	m.publish(m.next-m.sent, m.list[:m.count])
	m.sent, m.count = m.next, 0
}

// publish gives the segments of the size output bytes that start at m.sent to the range table.
func (m *mapping) publish(size uint32, segments []heapranges.Segment) {
	if observeMap != nil {
		observeMap(m.sent, size, append([]heapranges.Segment(nil), segments...))
	}
	inputs := [2]heapranges.Input{m.src, m.other}
	count := 1
	if m.other.P != nil {
		count = 2
	}
	heapranges.Map(unsafe.Add(m.dst, m.sent), uintptr(size), inputs[:count], segments, m.kind, m.owner)
}

// finish publishes the segments. The output bytes that no segment covers get the unknown origin. When the
// segments do not give the expected output (complete is false, or a segment did not fit), the whole output gets
// the unknown origin.
func (m *mapping) finish(complete bool) {
	if m.failed || (complete && m.next != m.size) {
		m.sent, m.next, m.count = 0, 0, 0
	}
	m.flush()
	if m.sent < m.size {
		unknown := [1]heapranges.Segment{{DstLen: m.size - m.sent, Flags: heapranges.SegmentUnknown | heapranges.SegmentSensitive}}
		m.publish(m.size-m.sent, unknown[:])
	}
}

// quotedWidth returns the number of bytes that strconv.AppendQuote (or AppendQuoteToASCII, or
// AppendQuoteToGraphic) writes for the rune r, which takes width bytes in the input.
func quotedWidth(r rune, width int, ascii, graphic bool) int {
	switch {
	case width == 1 && r == utf8.RuneError:
		return 4
	case r == '"' || r == '\\':
		return 2
	case ascii && r < utf8.RuneSelf && strconv.IsPrint(r):
		return 1
	case !ascii && (strconv.IsPrint(r) || graphic && strconv.IsGraphic(r)):
		return utf8.RuneLen(r)
	}
	switch r {
	case '\a', '\b', '\f', '\n', '\r', '\t', '\v':
		return 2
	}
	switch {
	case r < ' ' || r == 0x7f:
		return 4
	case r < 0x10000:
		return 6
	}
	return 10
}

type quoteScan struct {
	// bytes and runes are the size of the quoted text that the scan covered, with its 2 quote characters.
	bytes, runes int
	// complete is false when the scan stopped at the scan budget.
	complete bool
}

// mapQuoted adds the segments of the double-quoted form of s[:limit runes]: the opening quote, the bytes of
// each rune, and the closing quote.
func mapQuoted(m *mapping, s string, limit int, ascii, graphic bool) quoteScan {
	scan := quoteScan{bytes: 1, runes: 1, complete: true}
	m.constant(1)
	// The scan reads no byte after the budget: a rune that the budget cuts is not read.
	cut := len(s) > scanBudget
	if cut {
		s = s[:scanBudget]
	}
	offset := 0
	for offset < len(s) && limit > 0 {
		if cut && !utf8.FullRuneInString(s[offset:]) {
			break
		}
		r, width := utf8.DecodeRuneInString(s[offset:])
		out := quotedWidth(r, width, ascii, graphic)
		m.from(out, offset, width)
		scan.bytes += out
		// A rune that the quoted form keeps is 1 rune of output; an escape is ASCII.
		if out == width && r >= utf8.RuneSelf {
			scan.runes++
		} else {
			scan.runes += out
		}
		offset += width
		limit--
	}
	scannedBytes.Add(uint64(offset))
	scan.complete = !cut || limit == 0
	if scan.complete {
		m.constant(1)
		scan.bytes++
		scan.runes++
	}
	return scan
}

// hexShape describes how fmt prints the bytes of a value in hexadecimal.
type hexShape struct {
	// count is the number of input bytes that fmt prints.
	count int
	// prefix is true when a "0x" comes first (and before each byte when separated is true).
	prefix, separated bool
}

func (h hexShape) width() int {
	if h.count == 0 {
		return 0
	}
	width := 2 * h.count
	switch {
	case h.separated && h.prefix:
		width = 2*width + h.count - 1
	case h.separated:
		width += h.count - 1
	case h.prefix:
		width += 2
	}
	return width
}

// mapHex adds the segments of the hexadecimal text: each input byte gives its 2 digits, and the prefixes and
// the separators are constant. It reports whether it covered all the input bytes.
func mapHex(m *mapping, shape hexShape) bool {
	if shape.prefix {
		m.constant(2)
	}
	count := min(shape.count, scanBudget)
	between := 0
	if shape.separated {
		between = 1
		if shape.prefix {
			between = 3
		}
	}
	for i := range count {
		if i > 0 {
			m.constant(between)
		}
		m.from(2, i, 1)
	}
	scannedBytes.Add(uint64(count)) //nolint:gosec // The count is not negative.
	return count == shape.count
}

// mapCase adds the segments of the upper case form (or of the lower case form) of s, as strings.ToUpper and
// bytes.ToUpper make it: each rune gives the bytes of its mapped rune, and an invalid byte gives the 3 bytes of
// the replacement character. It reports whether it covered all the input bytes.
func mapCase(m *mapping, s string, upper bool, ranges []heapranges.Range) bool {
	offset, run := 0, 0
	for offset < len(s) {
		if offset >= scanBudget {
			break
		}
		if s[offset] < utf8.RuneSelf {
			// The case forms of an ASCII character are ASCII.
			offset++
			continue
		}
		r, width := utf8.DecodeRuneInString(s[offset:])
		if offset+width > scanBudget {
			break
		}
		out := utf8.RuneLen(utf8.RuneError)
		if r != utf8.RuneError || width != 1 {
			mapped := unicode.ToLower(r)
			if upper {
				mapped = unicode.ToUpper(r)
			}
			if size := utf8.RuneLen(mapped); size > 0 {
				out = size
			}
		}
		if out != width {
			m.aligned(offset-run, run, ranges)
			m.from(out, offset, width)
			run = offset + width
		}
		offset += width
	}
	m.aligned(offset-run, run, ranges)
	scannedBytes.Add(uint64(offset))
	return offset == len(s)
}

// mapReplace adds the segments of bytes.Replace(s, old, replacement, n), where replacement has size bytes:
// the parts of s (the input 0) and the copies of the replacement (the input 1), found again from left to right.
// It reports whether it covered all the bytes of s.
func mapReplace(m *mapping, s, old []byte, size, n int) bool {
	limit := min(len(s), scanBudget)
	start := 0
	complete := true
	for count := 0; n < 0 || count < n; count++ {
		match := start
		if len(old) != 0 {
			index := -1
			if start <= limit {
				index = bytes.Index(s[start:limit], old)
			}
			if index < 0 {
				// A match can be after the part that the scan reads.
				complete = limit == len(s)
				break
			}
			match += index
		} else if count != 0 {
			// An empty old value matches before the first rune, and after each rune.
			if start == len(s) {
				break
			}
			if start >= limit {
				complete = false
				break
			}
			_, width := utf8.DecodeRune(s[start:])
			match += width
		}
		m.exact(match-start, 0, start)
		m.exact(size, 1, 0)
		start = match + len(old)
	}
	scannedBytes.Add(uint64(min(start, limit)))
	if complete {
		m.exact(len(s)-start, 0, start)
	}
	return complete
}

// copiedPrefix returns the number of bytes of s that strings.Map copies before the first rune that it does not
// keep. That rune is the one of the call number first of the mapping function (no call when first is negative),
// or an invalid byte before it. When the scan budget ends first, the result is the number of bytes that the
// scan read: they are a part of the copied prefix.
func copiedPrefix(s string, first int) int {
	offset := 0
	for calls := 0; offset < len(s) && offset < scanBudget && calls != first; calls++ {
		width := 1
		if s[offset] >= utf8.RuneSelf {
			var r rune
			if r, width = utf8.DecodeRuneInString(s[offset:]); r == utf8.RuneError && width == 1 {
				break
			}
		}
		offset += width
	}
	scannedBytes.Add(uint64(offset))
	return offset
}
