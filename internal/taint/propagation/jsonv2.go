// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"bytes"
	"io"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// jsonV2Ready mirrors the flag that the hooks of the second implementation of encoding/json read in the runtime.
var jsonV2Ready atomic.Bool

// The declarations that the tools add to the jsontext package set this.
var jsonV2Woven bool

// jsonV2Fields is written before the wrappers are turned on, and not after.
var jsonV2Fields jsonV2Layout

// jsonV2Off has the hooks that a test turned off.
var jsonV2Off atomic.Uint32

// The hooks of the second implementation of encoding/json. The self-test checks that each one ran.
const (
	jsonV2HookFetch uint32 = 1 << (iota + 8)
	jsonV2HookReadValue
	jsonV2HookUnreadBuffer
	jsonV2HookAppendUnquote
	jsonV2HookMakeString
	jsonV2HookUnmarshal
	jsonV2HookDecode
	jsonV2HookObjectAny
)

// jsonV2DecoderHooks are the hooks that keep the buffer of a decoder memory that only instrumented code
// writes. When one of them is off, no buffer gets that record.
const jsonV2DecoderHooks = jsonV2HookFetch | jsonV2HookReadValue | jsonV2HookUnreadBuffer | jsonV2HookUnmarshal | jsonV2HookDecode

// bytesBufferReader is the type word of an io.Reader that holds a *bytes.Buffer: the jsontext decoder reads
// the content of such a reader in place.
var bytesBufferReader = func() unsafe.Pointer {
	var reader io.Reader = new(bytes.Buffer)
	return (*[2]unsafe.Pointer)(unsafe.Pointer(&reader))[0] //nolint:gosec // An interface value has 2 words.
}()

func setJSONV2Ready(ready bool) {
	jsonV2Ready.Store(ready)
	heapranges.SetJSONV2Ready(ready)
}

// jsonV2On counts 1 call of a hook, and reports whether the hook works.
func jsonV2On(hook uint32) bool {
	if !jsonV2Ready.Load() || jsonV2Off.Load()&hook != 0 {
		return false
	}
	enterJSON(hook)
	return true
}

// The decoder word of a goroutine is the address of the jsontext decoder of the json.Decoder whose Decode
// method runs on this goroutine. Decode sets it. The call of ReadValue that Decode makes on that decoder sets
// its low bit, for the time of the call: only then does the decoder read into memory that no code of the
// application can get.

// readsForDecode reports whether the jsontext decoder at d reads the value of the Decode method that runs on
// this goroutine.
func readsForDecode(d unsafe.Pointer) bool {
	return d != nil && heapranges.GoroutineDecoder() == uintptr(d)|1 && jsonV2Off.Load()&jsonV2DecoderHooks == 0
}

// JSONV2DecodeBegin runs when (*json.Decoder).Decode starts. It names the jsontext decoder of dec in the
// decoder word of the goroutine, and returns the word that it replaced. When ok is true, the caller gives that
// word to JSONV2DecodeEnd when Decode ends, also with a panic.
func JSONV2DecodeBegin(dec unsafe.Pointer) (saved uintptr, ok bool) {
	if !jsonV2On(jsonV2HookDecode) || dec == nil || !taintCanAppear() {
		return 0, false
	}
	inner := *(*unsafe.Pointer)(unsafe.Add(dec, jsonV2Fields.dec))
	return heapranges.SwapGoroutineDecoder(uintptr(inner)), true
}

// JSONV2DecodeEnd gives the goroutine the decoder word that it had before the Decode call: the one of an outer
// Decode call, when a reader or an unmarshal method of the application called Decode.
func JSONV2DecodeEnd(saved uintptr) {
	heapranges.SwapGoroutineDecoder(saved)
}

// JSONV2ReadValueBegin runs when (*jsontext.Decoder).ReadValue starts, before the decoder calls its reader. A
// call that Decode makes consumes the decoder word of the goroutine; the caller then calls JSONV2ReadValueEnd
// when ReadValue ends, also with a panic. Each other call gives a part of the buffer to the application: the
// array of the buffer becomes memory that the application can write.
func JSONV2ReadValueBegin(d unsafe.Pointer) bool {
	if !jsonV2On(jsonV2HookReadValue) || d == nil {
		return false
	}
	if heapranges.GoroutineDecoder() == uintptr(d) {
		heapranges.SwapGoroutineDecoder(uintptr(d) | 1)
		return true
	}
	exposeDecoderBuffer(d)
	return false
}

// JSONV2ReadValueEnd removes the decoder word that JSONV2ReadValueBegin set.
func JSONV2ReadValueEnd(d unsafe.Pointer) {
	if heapranges.GoroutineDecoder() == uintptr(d)|1 {
		heapranges.SwapGoroutineDecoder(0)
	}
}

// JSONV2UnreadBuffer runs before (*jsontext.Decoder).UnreadBuffer gives a part of the buffer to its caller.
func JSONV2UnreadBuffer(d unsafe.Pointer) {
	if jsonV2On(jsonV2HookUnreadBuffer) && d != nil {
		exposeDecoderBuffer(d)
	}
}

func exposeDecoderBuffer(d unsafe.Pointer) {
	if buf := *(*[]byte)(unsafe.Add(d, jsonV2Fields.buf)); cap(buf) != 0 && heapranges.Enabled() {
		exposeInput(bytesData(buf))
	}
}

// fetchState is the read buffer of a jsontext decoder, before or after a call of its fetch method.
type fetchState struct {
	decoder, buf             unsafe.Pointer
	size, cap                int
	prevStart, prevEnd       int
	base                     int64
	readerType, readerObject unsafe.Pointer
}

func fetchStateOf(d unsafe.Pointer) fetchState {
	buf := *(*[]byte)(unsafe.Add(d, jsonV2Fields.buf))
	reader := (*[2]unsafe.Pointer)(unsafe.Add(d, jsonV2Fields.rd))
	return fetchState{
		decoder: d, buf: bytesData(buf), size: len(buf), cap: cap(buf),
		prevStart: *(*int)(unsafe.Add(d, jsonV2Fields.prevStart)), prevEnd: *(*int)(unsafe.Add(d, jsonV2Fields.prevEnd)),
		base:       *(*int64)(unsafe.Add(d, jsonV2Fields.baseOffset)),
		readerType: reader[0], readerObject: reader[1],
	}
}

func (s fetchState) valid() bool {
	return 0 <= s.prevStart && s.prevStart <= s.prevEnd && s.prevEnd <= s.size && s.size <= s.cap
}

// newArray reports whether fetch reads into an array that it allocates: the first array of the decoder, or a
// larger one. The rule is the one of fetch.
func (s fetchState) newArray() bool {
	const maxBufferSize = 4 << 10
	if s.cap == 0 {
		return true
	}
	grow := s.cap <= maxBufferSize/2 && int64(s.cap) < (s.base+int64(s.prevEnd))/2
	return grow || (s.prevStart == 0 && s.size >= 3*s.cap/4)
}

// What JSONV2FetchBefore did, with the values of JSONRefillBefore.
const (
	// fetchMoves means that fetch moves its unread bytes and reads from its reader.
	fetchMoves uint8 = 1 << (iota + 4)
	// fetchForDecode means that fetch reads the value of a Decode call: the array that it reads into can be
	// memory that only instrumented code writes.
	fetchForDecode
)

// EnterJSONV2Fetch reports whether the hook of the fetch method of the jsontext decoder wraps the current
// call. It returns false in the call that the wrapper itself makes to the original function, for a nil decoder
// (the original function gives its own panic), and when no byte of the call can have a range.
func EnterJSONV2Fetch(token uint8, d unsafe.Pointer) bool {
	if heapranges.TakeGoroutineToken(token) || !jsonV2On(jsonV2HookFetch) {
		return false
	}
	if d == nil || !taintCanAppear() {
		return false
	}
	// A decoder with no reader does not read. A decoder on a bytes.Buffer takes the content of the buffer in
	// place: no byte moves.
	if reader := *(*unsafe.Pointer)(unsafe.Add(d, jsonV2Fields.rd)); reader == nil || reader == bytesBufferReader {
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

// JSONV2FetchBefore runs before fetch moves the unread bytes of the decoder at d to the start of its buffer, or
// to a new array, and reads into the rest. It saves the ranges of the unread bytes in the size bytes at logs.
// When the read writes into the same array, it clears the ranges of that array: a byte that the reader writes
// must not keep the range of the byte that it replaces. It returns the number of unread bytes, and what
// JSONV2FetchAfter and JSONRefillEnd must do.
func JSONV2FetchBefore(d, logs unsafe.Pointer, size uintptr) (int, uint8) {
	if size < unsafe.Sizeof(refillLogs{}) {
		return 0, 0
	}
	return saveFetchRanges(fetchStateOf(d), (*refillLogs)(logs))
}

//go:noinline
func saveFetchRanges(s fetchState, logs *refillLogs) (unread int, flags uint8) {
	defer heapranges.Recover("json: save of the taint ranges of the unread bytes")
	failJSONAnalysis()
	if !s.valid() || s.readerType == nil || s.readerType == bytesBufferReader {
		return 0, 0
	}
	flags = fetchMoves
	logs.array = uintptr(s.buf)
	unread = s.size - s.prevStart
	if s.newArray() {
		flags |= refillGrows
	}
	forDecode := readsForDecode(s.decoder)
	if forDecode {
		flags |= fetchForDecode
	}
	if s.cap != 0 {
		if !forDecode && heapranges.Enabled() {
			// Code of the application can get a part of this array.
			heapranges.Copy(s.buf, s.buf, 1, heapranges.Exposed, heapranges.GoroutineOwner())
		}
		if heapranges.MayHaveTaint(s.buf, uintptr(s.cap)) {
			if unread > 0 {
				logs.unread.Record(unsafe.Add(s.buf, s.prevStart), uintptr(unread), 0)
				flags |= refillSaved
			}
			if flags&refillGrows == 0 {
				heapranges.Clear(s.buf, uintptr(s.cap))
			}
		}
		if forDecode && flags&refillGrows == 0 && privateArray(s.buf, &logs.read) {
			flags |= refillPrivate
		}
	}
	// Only the reader of the decoder itself can label its next read with the Private kind: see saveDecoderRanges.
	if forDecode && flags&(refillGrows|refillPrivate) != 0 && heapranges.ExpectPrivateRead(s.readerObject) {
		flags |= refillExpected
	}
	return unread, flags
}

// JSONV2FetchAfter runs after fetch: the unread bytes, now at the start of the buffer, get the ranges that
// JSONV2FetchBefore saved in logs. An array that fetch allocated for the value of a Decode call is recorded as
// memory that only instrumented code writes.
func JSONV2FetchAfter(d, logs unsafe.Pointer, unread int, flags uint8) {
	if flags&fetchMoves != 0 {
		restoreFetchRanges(fetchStateOf(d), (*refillLogs)(logs), unread, flags)
	}
}

//go:noinline
func restoreFetchRanges(s fetchState, logs *refillLogs, unread int, flags uint8) {
	defer heapranges.Recover("json: taint ranges of the decoder buffer")
	failJSONAnalysis()
	if !s.valid() || s.cap == 0 {
		return
	}
	grown := uintptr(s.buf) != logs.array
	if s.prevStart != 0 || s.size < unread || grown != (flags&refillGrows != 0) {
		// The call did not move the bytes as fetch does: the source of each byte is not known.
		heapranges.Clear(s.buf, uintptr(s.cap))
		return
	}
	owner := heapranges.GoroutineOwner()
	kind := heapranges.Exposed
	if flags&fetchForDecode != 0 && (grown || flags&refillPrivate != 0) {
		kind = heapranges.Private
		read := s.size - unread
		if !heapranges.MayHaveTaint(s.buf, uintptr(s.cap)) {
			keepPrivate(s.buf)
		} else {
			// fetch can call its reader more than 1 time, and only the first read can have the Private kind. The
			// labels of a read with another kind move to a private record: see restoreDecoderRanges.
			logs.read.Reset()
			logs.read.Record(unsafe.Add(s.buf, unread), uintptr(read), 0)
			if !logs.read.Private() {
				heapranges.Clear(s.buf, uintptr(s.cap))
				keepPrivate(s.buf)
				if read > 0 {
					logs.read.Apply(unsafe.Add(s.buf, unread), uintptr(read), heapranges.Private, owner)
				}
			}
		}
	}
	if flags&refillSaved != 0 && unread > 0 {
		logs.unread.Apply(s.buf, uintptr(unread), kind, owner)
	}
}

// EnterJSONV2Unquote reports whether the hook of jsonwire.AppendUnquote wraps the current call, which appends
// the text of the size bytes of the quoted string at src to a slice with roomSize free bytes at room. It
// returns false in the call that the wrapper itself makes to the original function, and when neither the
// string nor the free bytes have a range.
func EnterJSONV2Unquote(token uint8, src unsafe.Pointer, size int, room unsafe.Pointer, roomSize int) bool {
	if heapranges.TakeGoroutineToken(token) || !jsonV2On(jsonV2HookAppendUnquote) {
		return false
	}
	if !heapranges.Enabled() {
		return false
	}
	tainted := size >= 2 && heapranges.MayHaveTaint(src, uintptr(size))
	if !tainted && (roomSize <= 0 || !heapranges.MayHaveTaint(room, uintptr(roomSize))) {
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

// JSONV2Unquoted runs after jsonwire.AppendUnquote appended the outSize bytes at out, which it made from the
// size bytes of the quoted string at src. fresh means that out is in an array that the call allocated. The
// appended bytes get the ranges of the input bytes that made each of them, only when all the bytes of the
// quoted string come from the request of this goroutine. If not, they have no range.
func JSONV2Unquoted(src unsafe.Pointer, size int, out unsafe.Pointer, outSize int, fresh bool) {
	if outSize > 0 {
		unquotedV2(src, size, out, outSize, fresh)
	}
}

//go:noinline
func unquotedV2(src unsafe.Pointer, size int, out unsafe.Pointer, outSize int, fresh bool) {
	defer heapranges.Recover("json: taint ranges of an unquoted string")
	failJSONAnalysis()
	if size < 2 || !mappable(outSize, size) || !tokenFromRequest(src, size) {
		// The free bytes of a slice that the caller uses again can have the ranges of an older text.
		if heapranges.MayHaveTaint(out, uintptr(outSize)) {
			heapranges.Clear(out, uintptr(outSize))
		}
		return
	}
	var m mapping
	m.dst, m.size, m.src = out, uint32(outSize), heapranges.Input{P: src, N: uintptr(size)} //nolint:gosec // mappable checked the sizes.
	// See unquoted: no code of the application gets the text of a string that is still in memory that only
	// instrumented code writes. A slice of the caller can be memory of the application.
	m.kind, m.owner = heapranges.Exposed, heapranges.GoroutineOwner()
	var log heapranges.RangeLog
	log.Record(src, uintptr(size), 0)
	if fresh && log.Private() {
		m.kind = heapranges.Private
		keepPrivate(out)
	}
	m.finish(mapJSONString(&m, unsafe.Slice((*byte)(src), size))) //nolint:gosec // The quoted string stays live through the call.
}

// EnterJSONV2String reports whether the hook of makeString wraps the current call, which makes a string from
// the size bytes at b. It returns false in the call that the wrapper itself makes to the original function.
func EnterJSONV2String(token uint8, b unsafe.Pointer, size int) bool {
	if heapranges.TakeGoroutineToken(token) || !jsonV2On(jsonV2HookMakeString) {
		return false
	}
	if b == nil || size <= 0 || !heapranges.Enabled() {
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

// JSONV2String runs after makeString returned made for the size bytes at b, which are the text of a JSON
// string. made is a new string with the ranges of b, or a string that an earlier call made from equal bytes,
// with the ranges that those bytes had. The result has the ranges of b when all the bytes at b come from the
// request of this goroutine, and no range if not. It is made when it does not have these ranges: the earlier
// string keeps its own.
func JSONV2String(b unsafe.Pointer, size int, made string) string {
	if len(made) != size || (!heapranges.MayHaveTaint(b, uintptr(size)) && !heapranges.MayHaveTaint(stringData(made), uintptr(size))) {
		return made
	}
	return stringOfToken(b, size, made)
}

//go:noinline
func stringOfToken(b unsafe.Pointer, size int, made string) (result string) {
	result = made
	defer heapranges.Recover("json: taint ranges of a decoded string")
	failJSONAnalysis()
	fromRequest := tokenFromRequest(b, size)
	if sameRanges(b, stringData(made), size, fromRequest) {
		return made
	}
	// The conversion copies the ranges of b.
	fresh := string(unsafe.Slice((*byte)(b), size)) //nolint:gosec // The bytes stay live through the call.
	if !fromRequest && heapranges.MayHaveTaint(stringData(fresh), uintptr(size)) {
		heapranges.Clear(stringData(fresh), uintptr(size))
	}
	return fresh
}

// sameRanges reports whether the size bytes at s have the ranges that the string of the bytes at b must have:
// those of b when fromRequest is true, none if not.
func sameRanges(b, s unsafe.Pointer, size int, fromRequest bool) bool {
	var storage [2][heapranges.MaxRanges]heapranges.Range
	got := heapranges.Ranges(s, uintptr(size), storage[0][:0])
	if !fromRequest {
		return len(got) == 0
	}
	want := heapranges.Ranges(b, uintptr(size), storage[1][:0])
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// EnterJSONV2Object reports whether the hook of unmarshalObjectAny wraps the current call, which decodes a JSON
// object into a map with values of no static type. It returns false in the call that the wrapper itself makes
// to the original function. The calls that the original function makes for the objects inside the object are
// wrapped.
func EnterJSONV2Object(token uint8) bool {
	if heapranges.TakeGoroutineToken(token) || !jsonV2On(jsonV2HookObjectAny) {
		return false
	}
	if !heapranges.Enabled() {
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

// JSONV2ObjectKey runs for each key of the map that unmarshalObjectAny made. The function makes a key with a
// conversion that keeps the range of each byte, and not with makeString. A key keeps its ranges only when all
// its bytes come from the request of this goroutine. If not, the caller replaces it with the result, which
// has the same text and no range.
func JSONV2ObjectKey(name string) (string, bool) {
	if name == "" || !heapranges.MayHaveTaint(stringData(name), uintptr(len(name))) || tokenFromRequest(stringData(name), len(name)) {
		return name, false
	}
	return keyWithNoRange(name), true
}

//go:noinline
func keyWithNoRange(name string) (result string) {
	result = name
	defer heapranges.Recover("json: taint ranges of an object key")
	failJSONAnalysis()
	fresh := string(append([]byte(nil), name...))
	heapranges.Clear(stringData(fresh), uintptr(len(fresh)))
	return fresh
}

// JSONV2Unmarshal runs before Unmarshal of encoding/json/v2 decodes the size bytes at in into destination.
// When a method of the application can run during the decode, the array of the input becomes memory that the
// application can write, before any such code runs. It reports whether the caller must give the array to
// JSONV2Expose when its options have unmarshal functions: these are also code of the application.
func JSONV2Unmarshal(in unsafe.Pointer, size int, destination any) bool {
	if !jsonV2On(jsonV2HookUnmarshal) || in == nil || size == 0 || !heapranges.Enabled() {
		return false
	}
	if !mayRunCode(destination) {
		return true
	}
	exposeInput(in)
	return false
}

// JSONV2Expose makes the array at in memory that the application can write.
func JSONV2Expose(in unsafe.Pointer) {
	exposeInput(in)
}

func init() {
	knobs.SetJSONV2HooksOff = func(hooks ...string) {
		off := uint32(0)
		for _, name := range hooks {
			for _, entry := range jsonV2Hooks {
				if entry.name == name {
					off |= entry.hook
				}
			}
		}
		jsonV2Off.Store(off)
	}
	knobs.JSONDecoderWord = heapranges.GoroutineDecoder
	knobs.ForgetJSONDecoderWords = heapranges.ForgetGoroutineDecoders
	knobs.SetJSONDecoderWord = heapranges.SwapGoroutineDecoder
	knobs.PrivateArray = func(array []byte) bool {
		if cap(array) == 0 {
			return false
		}
		p, size := bytesData(array), uintptr(cap(array))
		var log heapranges.RangeLog
		if heapranges.MayHaveTaint(p, size) {
			log.Record(p, size, 0)
			return log.Private()
		}
		return privateArray(p, &log)
	}
	knobs.KeepPrivate = func(array []byte) { keepPrivate(bytesData(array)) }
	knobs.JSONDecoderBuffer = func(decoder unsafe.Pointer) (inner unsafe.Pointer, buffer []byte) {
		if decoder == nil || !jsonV2Ready.Load() {
			return nil, nil
		}
		if inner = *(*unsafe.Pointer)(unsafe.Add(decoder, jsonV2Fields.dec)); inner != nil {
			buffer = *(*[]byte)(unsafe.Add(inner, jsonV2Fields.buf))
		}
		return inner, buffer
	}
}
