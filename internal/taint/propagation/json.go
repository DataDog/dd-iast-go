// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"math"
	"sync/atomic"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// jsonReady mirrors the flag that the encoding/json hooks read in the runtime.
var jsonReady atomic.Bool

// The declarations that the tools add to the first implementation of encoding/json set this.
var jsonWoven bool

// jsonFields is written before the wrappers are turned on, and not after.
var jsonFields jsonLayout

// jsonAnalysisFailure makes the range work of a JSON hook panic when it counts down to 0, for tests.
var jsonAnalysisFailure atomic.Int64

// The hooks of encoding/json. The self-test checks that each one ran.
const (
	jsonHookRefill uint32 = 1 << iota
	jsonHookUnquoteBytes
	jsonHookValueQuoted
	jsonHookLiteralStore
	jsonHookUnmarshal
)

// jsonProbeSeen collects the hooks that ran during the self-test. jsonProbing is on only during the self-test.
var (
	jsonProbing   atomic.Bool
	jsonProbeSeen atomic.Uint32
)

func setJSONReady(ready bool) {
	jsonReady.Store(ready)
	heapranges.SetJSONReady(ready)
}

func failJSONAnalysis() {
	if jsonAnalysisFailure.Load() != 0 && jsonAnalysisFailure.Add(-1) == 0 {
		panic("forced failure of the range work of a JSON hook")
	}
}

// enterJSON counts 1 call of a hooked JSON function in a request that is analyzed, with or without taint.
func enterJSON(hook uint32) {
	if jsonProbing.Load() {
		jsonProbeSeen.Or(hook)
	}
	if heapranges.GoroutineOwner() != heapranges.NoOwner && heapranges.Enabled() {
		telemetry.ExecutedPropagation.Add(1)
	}
}

// tokenFromRequest reports whether each of the n bytes of a raw JSON token at p has an origin of the request of
// this goroutine, which the range table trusts now. A token with a byte of another request, of no request, or
// with a label that is not trusted, must give a value with no taint.
func tokenFromRequest(p unsafe.Pointer, n int) bool {
	owner := heapranges.GoroutineOwner()
	if owner == heapranges.NoOwner || n <= 0 || uint64(n) > math.MaxUint32 {
		return false
	}
	var storage [heapranges.MaxRanges]heapranges.Range
	next := uint32(0)
	for _, r := range heapranges.Ranges(p, uintptr(n), storage[:0]) {
		if r.Off != next || r.Flags&1 != 0 || r.Origin.Owner() != owner {
			return false
		}
		next += r.Len
	}
	return next == uint32(n)
}

// decoderState is the read buffer of a json.Decoder, with the start of its unread bytes.
type decoderState struct {
	buf              unsafe.Pointer
	size, cap, scanp int
}

func decoderStateOf(dec unsafe.Pointer) decoderState {
	buf := *(*[]byte)(unsafe.Add(dec, jsonFields.buf))
	return decoderState{buf: bytesData(buf), size: len(buf), cap: cap(buf), scanp: *(*int)(unsafe.Add(dec, jsonFields.scanp))}
}

func (s decoderState) valid() bool { return 0 <= s.scanp && s.scanp <= s.size && s.size <= s.cap }

// minRead is the free space below which (*json.Decoder).refill allocates a larger array.
const minRead = 512

// What JSONRefillBefore did.
const (
	// refillSaved means that the log has the ranges of the unread bytes.
	refillSaved uint8 = 1 << iota
	// refillGrows means that refill allocates a new array.
	refillGrows
	// refillExpected means that the reader of the decoder can label its next read with the Private kind.
	refillExpected
	// refillPrivate means that refill reads into the array that the decoder has, and that this array has the
	// record of memory that only instrumented code writes.
	refillPrivate
)

// refillLogs holds the ranges of the unread bytes of a decoder, and those that a hooked source set on the bytes
// of the read. array is the address of the buffer before the call: it is only compared.
type refillLogs struct {
	unread, read heapranges.RangeLog
	array        uintptr
}

// EnterJSONRefill reports whether the hook of (*json.Decoder).refill wraps the current call. It returns false
// in the call that the wrapper itself makes to the original function, for a nil decoder (the original function
// gives its own panic), and when no byte of the call can have a range.
func EnterJSONRefill(token uint8, dec unsafe.Pointer) bool {
	if heapranges.TakeGoroutineToken(token) || !jsonReady.Load() {
		return false
	}
	enterJSON(jsonHookRefill)
	if dec == nil || !taintCanAppear() {
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

// JSONRefillBefore runs before (*json.Decoder).refill moves the unread bytes of dec to the start of its buffer,
// or to a new array, and reads into the rest. It saves the ranges of the unread bytes in the size bytes at
// logs. When the read writes into the same array, it clears the ranges of that array: a byte that the reader
// writes must not keep the range of the byte that it replaces. It returns the number of unread bytes, and what
// JSONRefillAfter and JSONRefillEnd must do.
func JSONRefillBefore(dec, logs unsafe.Pointer, size uintptr) (int, uint8) {
	if size < unsafe.Sizeof(refillLogs{}) {
		return 0, 0
	}
	return saveDecoderRanges(dec, decoderStateOf(dec), (*refillLogs)(logs))
}

//go:noinline
func saveDecoderRanges(dec unsafe.Pointer, s decoderState, logs *refillLogs) (unread int, flags uint8) {
	defer heapranges.Recover("json: save of the taint ranges of the unread bytes")
	failJSONAnalysis()
	if !s.valid() {
		return 0, 0
	}
	logs.array = uintptr(s.buf)
	unread = s.size - s.scanp
	if s.cap-unread < minRead {
		flags |= refillGrows
	}
	if s.cap != 0 && heapranges.MayHaveTaint(s.buf, uintptr(s.cap)) {
		if unread > 0 {
			logs.unread.Record(unsafe.Add(s.buf, s.scanp), uintptr(unread), 0)
			flags |= refillSaved
		}
		if flags&refillGrows == 0 {
			heapranges.Clear(s.buf, uintptr(s.cap))
		}
	}
	if flags&refillGrows == 0 && privateArray(s.buf, &logs.read) {
		flags |= refillPrivate
	}
	// The reader gets a part of an array that only instrumented code writes. Only the reader of the decoder
	// itself can label its read with the Private kind: a reader that gives this part to another reader can
	// change the bytes after that read.
	reader := (*[2]unsafe.Pointer)(unsafe.Add(dec, jsonFields.r))[1] // The second word of an interface value is its data pointer.
	if flags&(refillGrows|refillPrivate) != 0 && heapranges.ExpectPrivateRead(reader) {
		flags |= refillExpected
	}
	return unread, flags
}

// privateArray reports whether the array at p, which has no range, has the record of memory that only
// instrumented code writes. The record of an array shows only on a label: the array gets a label that keeps
// its kind, for a moment. log is scratch space.
func privateArray(p unsafe.Pointer, log *heapranges.RangeLog) bool {
	if p == nil || heapranges.SetLabel(p, 1, privateMark, heapranges.Recorded) == heapranges.SetNothing {
		return false
	}
	log.Reset()
	log.Record(p, 1, 0)
	private := log.Private()
	log.Reset()
	heapranges.Clear(p, 1)
	return private
}

// JSONRefillEnd runs when the call of (*json.Decoder).refill that JSONRefillBefore prepared ends, also with a
// panic of the reader: a later read of this goroutine must not get the Private kind.
func JSONRefillEnd(flags uint8) {
	if flags&refillExpected != 0 {
		heapranges.EndPrivateRead()
	}
}

// JSONRefillAfter runs after (*json.Decoder).refill: the unread bytes, now at the start of the buffer, get the
// ranges that JSONRefillBefore saved in logs. An array that refill allocated is recorded as memory that only
// instrumented code writes.
func JSONRefillAfter(dec, logs unsafe.Pointer, unread int, flags uint8) {
	// A source that took the record of the expected read labelled the array with the Private kind.
	exposedLabels := flags&refillExpected == 0 || heapranges.EndPrivateRead()
	restoreDecoderRanges(decoderStateOf(dec), (*refillLogs)(logs), unread, flags, exposedLabels)
}

//go:noinline
func restoreDecoderRanges(s decoderState, logs *refillLogs, unread int, flags uint8, exposedLabels bool) {
	defer heapranges.Recover("json: taint ranges of the decoder buffer")
	failJSONAnalysis()
	if !s.valid() || s.cap == 0 {
		return
	}
	grown := uintptr(s.buf) != logs.array
	if s.scanp != 0 || s.size < unread || grown != (flags&refillGrows != 0) {
		// The call did not move the bytes as refill does: the source of each byte is not known.
		heapranges.Clear(s.buf, uintptr(s.cap))
		return
	}
	owner := heapranges.GoroutineOwner()
	if grown || flags&refillPrivate != 0 {
		read := s.size - unread
		switch {
		case !heapranges.MayHaveTaint(s.buf, uintptr(s.cap)):
			keepPrivate(s.buf)
		case exposedLabels:
			// The labels of the read have the kind of memory that the application can write: the reader of the
			// decoder, or a reader that it gave the array to, was able to change the bytes after a source
			// labelled them. Only the reader had the array, and it must not keep it, so the labels move to a
			// private record. The move trusts a label only when its bytes are still those that the source wrote.
			logs.read.Reset()
			logs.read.Record(unsafe.Add(s.buf, unread), uintptr(read), 0)
			heapranges.Clear(s.buf, uintptr(s.cap))
			keepPrivate(s.buf)
			if read > 0 {
				logs.read.Apply(unsafe.Add(s.buf, unread), uintptr(read), heapranges.Private, owner)
			}
		}
	}
	if flags&refillSaved != 0 && unread > 0 {
		logs.unread.Apply(s.buf, uintptr(unread), heapranges.Private, owner)
	}
}

// EnterJSONLiteral reports whether the hook of (*decodeState).literalStore wraps the current call, which
// decodes the size bytes of the raw token at item. It returns false in the call that the wrapper itself makes
// to the original function, and for a token that keeps its ranges: one with no range, or one whose bytes all
// come from the request of this goroutine.
func EnterJSONLiteral(token uint8, item unsafe.Pointer, size int) bool {
	if heapranges.TakeGoroutineToken(token) || !jsonReady.Load() {
		return false
	}
	enterJSON(jsonHookLiteralStore)
	if size <= 0 || !heapranges.Enabled() || !heapranges.MayHaveTaint(item, uintptr(size)) || tokenFromRequest(item, size) {
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

// JSONHideLiteral runs before (*decodeState).literalStore decodes a token that must give a value with no
// taint. It saves the ranges of the token in the logSize bytes at log, and removes them: each copy that the
// original function makes of the token then has no range.
func JSONHideLiteral(item unsafe.Pointer, size int, log unsafe.Pointer, logSize uintptr) bool {
	if logSize < unsafe.Sizeof(heapranges.RangeLog{}) {
		return false
	}
	hideLiteral(item, size, (*heapranges.RangeLog)(log))
	return true
}

//go:noinline
func hideLiteral(item unsafe.Pointer, size int, log *heapranges.RangeLog) {
	defer heapranges.Recover("json: save of the taint ranges of a token")
	failJSONAnalysis()
	log.Record(item, uintptr(size), 0)
	heapranges.Clear(item, uintptr(size))
}

// JSONShowLiteral runs after (*decodeState).literalStore: the token gets the ranges that JSONHideLiteral saved.
func JSONShowLiteral(item unsafe.Pointer, size int, log unsafe.Pointer, saved bool) {
	if saved {
		showLiteral(item, size, (*heapranges.RangeLog)(log))
	}
}

//go:noinline
func showLiteral(item unsafe.Pointer, size int, log *heapranges.RangeLog) {
	defer heapranges.Recover("json: taint ranges of a token")
	failJSONAnalysis()
	log.Apply(item, uintptr(size), heapranges.Private, heapranges.GoroutineOwner())
}

// EnterJSONUnquote reports whether the hook of unquoteBytes wraps the current call, which decodes the size
// bytes of the quoted string at s. It returns false in the call that the wrapper itself makes to the original
// function, and for a string with no range.
func EnterJSONUnquote(token uint8, s unsafe.Pointer, size int) bool {
	if heapranges.TakeGoroutineToken(token) || !jsonReady.Load() {
		return false
	}
	enterJSON(jsonHookUnquoteBytes)
	if size < 2 || !heapranges.Enabled() || !heapranges.MayHaveTaint(s, uintptr(size)) {
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

// JSONUnquoted runs after unquoteBytes decoded the size bytes of the quoted string at s into the outSize bytes
// at out. A result that is a part of s already has its ranges. A result in a new array gets the ranges of the
// input bytes that made each of its bytes, only when all the bytes of the quoted string come from the request
// of this goroutine.
func JSONUnquoted(s unsafe.Pointer, size int, out unsafe.Pointer, outSize int, ok bool) {
	if !ok || outSize <= 0 || out == unsafe.Add(s, 1) || !mappable(outSize, size) {
		return
	}
	unquoted(s, size, out, outSize)
}

//go:noinline
func unquoted(s unsafe.Pointer, size int, out unsafe.Pointer, outSize int) {
	defer heapranges.Recover("json: taint ranges of an unquoted string")
	failJSONAnalysis()
	if !tokenFromRequest(s, size) {
		return
	}
	var m mapping
	m.dst, m.size, m.src = out, uint32(outSize), heapranges.Input{P: s, N: uintptr(size)} //nolint:gosec // mappable checked the sizes.
	// A method of the application with the unmarshal role can get the result. Before a decode that can run
	// such a method, the input becomes memory that the application can write. So when the quoted string is
	// still in memory that only instrumented code writes, no code of the application gets the result.
	m.kind, m.owner = heapranges.Exposed, heapranges.GoroutineOwner()
	var log heapranges.RangeLog
	log.Record(s, uintptr(size), 0)
	if log.Private() {
		m.kind = heapranges.Private
		keepPrivate(out)
	}
	m.finish(mapJSONString(&m, unsafe.Slice((*byte)(s), size))) //nolint:gosec // The quoted string stays live through the call.
}

// hex4 returns the value of the 4 hexadecimal digits of the escape \uXXXX at the start of s, or -1.
func hex4(s []byte) rune {
	if len(s) < 6 || s[0] != '\\' || s[1] != 'u' {
		return -1
	}
	var r rune
	for _, c := range s[2:6] {
		switch {
		case '0' <= c && c <= '9':
			c -= '0'
		case 'a' <= c && c <= 'f':
			c = c - 'a' + 10
		case 'A' <= c && c <= 'F':
			c = c - 'A' + 10
		default:
			return -1
		}
		r = r*16 + rune(c)
	}
	return r
}

// mapJSONString adds the segments of the text of the quoted JSON string token: the bytes that the decoder copies,
// the byte or the rune of each escape, and the 3 bytes of the replacement character for each invalid byte. It
// reports whether it covered all the bytes of the string.
func mapJSONString(m *mapping, token []byte) bool {
	const replacement = 3
	end := len(token) - 1
	limit := min(end, scanBudget)
	at, run := 1, 1
	flush := func() {
		m.exact(at-run, 0, run)
	}
	for at < limit {
		c := token[at]
		switch {
		case c == '\\':
			flush()
			if at+1 >= end {
				return false
			}
			width, out := 2, 1
			if token[at+1] == 'u' {
				r := hex4(token[at:end])
				if r < 0 {
					return false
				}
				width, out = 6, utf8.RuneLen(r)
				if utf16.IsSurrogate(r) {
					out = replacement
					if pair := utf16.DecodeRune(r, hex4(token[at+6:end])); pair != unicode.ReplacementChar {
						width, out = 12, utf8.RuneLen(pair)
					}
				}
			}
			if at+width > limit {
				scannedBytes.Add(uint64(at)) //nolint:gosec // The offset is not negative.
				return false
			}
			m.from(out, at, width)
			at += width
			run = at
		case c < utf8.RuneSelf:
			at++
		default:
			r, width := utf8.DecodeRune(token[at:end])
			if at+width > limit {
				// The scan budget ends inside the rune.
				flush()
				scannedBytes.Add(uint64(at)) //nolint:gosec // The offset is not negative.
				return false
			}
			if r == utf8.RuneError && width == 1 {
				flush()
				m.from(replacement, at, 1)
				run = at + 1
			}
			at += width
		}
	}
	flush()
	scannedBytes.Add(uint64(at)) //nolint:gosec // The offset is not negative.
	return at == end
}

// EnterJSONValueQuoted reports whether the hook of (*decodeState).valueQuoted wraps the current call, and the
// offset of the token that the call decodes in the input of d. It returns false in the call that the wrapper
// itself makes to the original function, and when the input has no range.
func EnterJSONValueQuoted(token uint8, d unsafe.Pointer) (int, bool) {
	if heapranges.TakeGoroutineToken(token) || !jsonReady.Load() {
		return 0, false
	}
	enterJSON(jsonHookValueQuoted)
	if d == nil || !heapranges.Enabled() {
		return 0, false
	}
	data := *(*[]byte)(unsafe.Add(d, jsonFields.data))
	start := *(*int)(unsafe.Add(d, jsonFields.off)) - 1
	if start < 0 || start >= len(data) || !heapranges.MayHaveTaint(bytesData(data), uintptr(len(data))) {
		return 0, false
	}
	heapranges.SetGoroutineToken(token)
	return start, true
}

// JSONQuotedValue runs after (*decodeState).valueQuoted returned the string value, made from the token that
// starts at the offset start of the input of d. The value keeps its ranges only when all the bytes of the token
// come from the request of this goroutine.
func JSONQuotedValue(d unsafe.Pointer, start int, value string) {
	if len(value) == 0 || !heapranges.MayHaveTaint(stringData(value), uintptr(len(value))) {
		return
	}
	data := *(*[]byte)(unsafe.Add(d, jsonFields.data))
	end := *(*int)(unsafe.Add(d, jsonFields.off)) - 1
	known := 0 <= start && start < end && end <= len(data)
	if known && tokenFromRequest(unsafe.Add(bytesData(data), start), end-start) {
		return
	}
	clearJSONRanges(stringData(value), len(value))
}

//go:noinline
func clearJSONRanges(p unsafe.Pointer, size int) {
	defer heapranges.Recover("json: clear of the taint ranges")
	failJSONAnalysis()
	heapranges.Clear(p, uintptr(size))
}

// JSONUnmarshal runs before (*decodeState).unmarshal decodes the input of d into destination. When code of the
// application can run during the decode, that code can get, and write, a part of the input: the array of the
// input then becomes memory that the application can write, before any such code runs.
func JSONUnmarshal(d unsafe.Pointer, destination any) {
	if !jsonReady.Load() {
		return
	}
	enterJSON(jsonHookUnmarshal)
	if d == nil || !heapranges.Enabled() {
		return
	}
	data := *(*[]byte)(unsafe.Add(d, jsonFields.data))
	if len(data) == 0 || !mayRunCode(destination) {
		return
	}
	exposeInput(bytesData(data))
}

// exposeInput makes the array at p memory that the application can write. A copy of 1 byte onto itself changes
// no range, and gives the array the kind of its destination.
//
//go:noinline
func exposeInput(p unsafe.Pointer) {
	defer heapranges.Recover("json: exposure of the input")
	failJSONAnalysis()
	heapranges.Copy(p, p, 1, heapranges.Exposed, heapranges.GoroutineOwner())
}

func init() {
	knobs.JSONReady = func() bool { return jsonReady.Load() || jsonV2Ready.Load() }
	knobs.RestartJSON = func(failure string) {
		layoutFailure = failure == "layout"
		goVersion = runtimeVersion
		if failure == "minor" {
			goVersion = func() string { return "go1.25.0" }
		}
		probeFailure = ""
		if failure != "layout" && failure != "minor" {
			probeFailure = failure
		}
		startJSON()
		startJSONV2()
	}
	knobs.FailJSONAnalysis = jsonAnalysisFailure.Store
	knobs.PendingJSONFailure = jsonAnalysisFailure.Load
	knobs.JSONVariant = jsonVariant
}
