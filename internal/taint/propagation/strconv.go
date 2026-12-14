// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"math"
	"strconv"
	"sync/atomic"
	"unicode/utf8"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// strconvReady mirrors the flag that the strconv hooks read in the runtime.
var strconvReady atomic.Bool

// The declarations that the tools add to strconv set this.
var strconvWoven bool

func setStrconvReady(ready bool) {
	strconvReady.Store(ready)
	heapranges.SetStrconvReady(ready)
}

// strconvHookPoints is the number of functions of strconv that the rules hook.
const strconvHookPoints = 5

// EnterStrconv reports whether a strconv hook wraps the current call. It returns false in the call that the
// wrapper itself makes to the original function.
func EnterStrconv(token uint8) bool { return enterCounted(token) }

// enterCounted is EnterFmt for a hook that runs 1 time for each call of its function: a call that the hook wraps
// is 1 propagation of the request that the goroutine serves.
func enterCounted(token uint8) bool {
	if !EnterFmt(token) {
		return false
	}
	if heapranges.GoroutineOwner() != heapranges.NoOwner {
		telemetry.ExecutedPropagation.Add(1)
	}
	return true
}

// overlaps reports whether the n bytes at p and the m bytes at q share memory.
func overlaps(p unsafe.Pointer, n int, q unsafe.Pointer, m int) bool {
	return uintptr(p) < uintptr(q)+uintptr(m) && uintptr(q) < uintptr(p)+uintptr(n)
}

// StrconvQuoted runs after strconv made out, the quoted form of s. The bytes of each quoted rune get the range
// of that rune.
func StrconvQuoted(out, s string, quote byte, ascii, graphic bool) {
	if len(out) == 0 || len(s) == 0 || !heapranges.MayHaveTaint(stringData(s), uintptr(len(s))) {
		return
	}
	mapQuotedResult(stringData(out), len(out), s, quote == '"', ascii, graphic, heapranges.Immutable)
}

// mapQuotedResult maps the size bytes at dst, which are the quoted form of s. When known is false, the form is
// not one that the scanner knows, and the whole output gets the unknown origin.
//
//go:noinline
func mapQuotedResult(dst unsafe.Pointer, size int, s string, known, ascii, graphic bool, kind heapranges.Kind) {
	defer heapranges.Recover("strconv: taint ranges of a quoted output")
	if !mappable(size, len(s)) {
		return
	}
	var m mapping
	m.dst, m.size = dst, uint32(size) //nolint:gosec // mappable checked the size.
	m.src = heapranges.Input{P: stringData(s), N: uintptr(len(s))}
	m.kind, m.owner = kind, heapranges.GoroutineOwner()
	complete := false
	if known {
		complete = mapQuoted(&m, s, math.MaxInt, ascii, graphic).complete
	} else {
		m.failed = true
	}
	m.finish(complete)
}

// StrconvAppended runs after strconv appended the quoted form of s to dst, and returned out. The content of dst
// keeps its ranges, also in a new array, and the bytes of each quoted rune get the range of that rune.
func StrconvAppended(out, dst []byte, s string, ascii, graphic bool) {
	n := len(dst)
	if len(out) <= n {
		return
	}
	array, old := bytesData(out), bytesData(dst)
	tainted := len(s) != 0 && heapranges.MayHaveTaint(stringData(s), uintptr(len(s)))
	moved := array != old && n != 0
	if !tainted && !heapranges.MayHaveTaint(array, uintptr(len(out))) && (!moved || !heapranges.MayHaveTaint(old, uintptr(n))) {
		return
	}
	if moved {
		copyAppended(array, old, n)
	}
	added := out[n:]
	switch {
	case !tainted:
		clearAppended(bytesData(added), len(added))
	default:
		// An output that shares memory with its input gives no mapping from the input.
		known := !overlaps(bytesData(added), len(added), stringData(s), len(s))
		mapQuotedResult(bytesData(added), len(added), s, known, ascii, graphic, heapranges.Exposed)
	}
}

//go:noinline
func copyAppended(dst, src unsafe.Pointer, size int) {
	defer heapranges.Recover("strconv: copy of the taint ranges")
	heapranges.Copy(dst, src, uintptr(size), heapranges.Exposed, heapranges.GoroutineOwner())
}

//go:noinline
func clearAppended(p unsafe.Pointer, size int) {
	defer heapranges.Recover("strconv: clear of the taint ranges")
	heapranges.Clear(p, uintptr(size))
}

// StrconvUnquoted runs after strconv made out from the quoted text at the start of in. An output that is a part
// of in already has its ranges. In a new output, the bytes of each character get the range of the bytes that
// made it.
func StrconvUnquoted(out, in string) {
	if len(out) == 0 || len(in) == 0 || overlaps(stringData(out), len(out), stringData(in), len(in)) ||
		!heapranges.MayHaveTaint(stringData(in), uintptr(len(in))) {
		return
	}
	mapUnquotedResult(out, in)
}

//go:noinline
func mapUnquotedResult(out, in string) {
	defer heapranges.Recover("strconv: taint ranges of an unquoted output")
	if !mappable(len(out), len(in)) {
		return
	}
	var m mapping
	m.dst, m.size = stringData(out), uint32(len(out)) //nolint:gosec // mappable checked the size.
	m.src = heapranges.Input{P: stringData(in), N: uintptr(len(in))}
	m.kind, m.owner = heapranges.Immutable, heapranges.GoroutineOwner()
	m.finish(mapUnquoted(&m, in))
}

// mapUnquoted adds the segments of the text that strconv.Unquote makes from the quoted text at the start of in:
// each character gives its bytes. It reports whether it covered the whole quoted text.
func mapUnquoted(m *mapping, in string) bool {
	read, complete := scanQuoted(m, in)
	scannedBytes.Add(uint64(read)) //nolint:gosec // The count is not negative.
	return complete
}

// scanQuoted is mapUnquoted. It also returns the number of bytes of in that it read.
func scanQuoted(m *mapping, in string) (int, bool) {
	quote := in[0]
	offset := 1
	if quote == '`' {
		// A raw string keeps its bytes, without the carriage returns.
		for ; offset < len(in) && in[offset] != quote; offset++ {
			if offset >= scanBudget {
				return offset, false
			}
			if in[offset] != '\r' {
				m.from(1, offset, 1)
			}
		}
		return offset, true
	}
	if quote != '"' && quote != '\'' {
		m.failed = true
		return offset, false
	}
	for offset < len(in) && in[offset] != quote {
		r, multibyte, tail, err := strconv.UnquoteChar(in[offset:], quote)
		if err != nil {
			m.failed = true
			return offset, false
		}
		used := len(in) - offset - len(tail)
		if offset+used > scanBudget {
			return offset, false
		}
		width := 1
		if r >= utf8.RuneSelf && multibyte {
			width = utf8.RuneLen(r)
		}
		m.from(width, offset, used)
		offset += used
		if quote == '\'' {
			break
		}
	}
	return offset, true
}

func init() {
	if strconvWoven {
		telemetry.InstrumentedPropagation.Add(strconvHookPoints)
	}
	knobs.StrconvHookPoints = strconvHookPoints
	knobs.StrconvReady = strconvReady.Load
	knobs.RestartStrconv = func(failure string) {
		setStrconvReady(false)
		goVersion = runtimeVersion
		if failure == "minor" {
			goVersion = func() string { return "go1.25.0" }
		}
		probeFailure = ""
		if failure != "minor" {
			probeFailure = failure
		}
		startStrconv()
		goVersion, probeFailure = runtimeVersion, ""
	}
	startStrconv()
}

// startStrconv turns the strconv wrappers on when the Go version is a supported one and the self-test passes.
func startStrconv() {
	if !strconvWoven || !heapranges.Enabled() {
		return
	}
	reason := ""
	if !supportedMinor() {
		reason = "unsupported Go version " + goVersion()
	} else {
		setStrconvReady(true)
		if hook := probeStrconv(); hook != "" {
			setStrconvReady(false)
			reason = "self-test: the hook of " + hook + " does not work"
		}
	}
	if reason != "" {
		telemetry.HeapTaintProbeFailures.Add(1)
		instrumentation.Instance.Logger().Warn("strconv taint propagation disabled: %s", reason)
	}
}

// probeStrconv checks each strconv hook on a value that it labels. It returns the name of the first hook that
// does not work, or "" when all work.
func probeStrconv() (hook string) {
	defer func() {
		if recover() != nil {
			hook = "strconv (panic)"
		}
	}()
	// The text has a character that each quoted form escapes, and its quoted form has an escape to remove.
	value := []byte("taint\tself-test\"taint\\tself-test\"")
	const size = 15
	p := bytesData(value)
	if !heapranges.Set(p, uintptr(len(value)), probeOrigin, heapranges.Immutable) {
		return "strconv (label)"
	}
	defer heapranges.Clear(p, uintptr(len(value)))
	whole := unsafe.String(unsafe.SliceData(value), len(value)) //nolint:gosec // The value stays live through the self-test.
	text, quoted := whole[:size], whole[size:]
	check := func(name, result string, from, to int) {
		if hook == "" && (probeFailure == name || !covered(result, from, to)) {
			hook = name
		}
		if result != "" {
			heapranges.Clear(stringData(result), uintptr(len(result)))
		}
	}
	result := strconv.Quote(text)
	check("quoteWith", result, 1, len(result)-1)
	result, _ = strconv.Unquote(quoted)
	check("unquote", result, 0, len(result))
	for _, appender := range []struct {
		name   string
		append func([]byte, string) []byte
	}{
		{"AppendQuote", strconv.AppendQuote},
		{"AppendQuoteToASCII", strconv.AppendQuoteToASCII},
		{"AppendQuoteToGraphic", strconv.AppendQuoteToGraphic},
	} {
		appended := appender.append(make([]byte, 1, 64), text)
		check(appender.name, unsafe.String(unsafe.SliceData(appended), len(appended)), 2, len(appended)-1) //nolint:gosec // The slice stays live through the check.
	}
	return hook
}
