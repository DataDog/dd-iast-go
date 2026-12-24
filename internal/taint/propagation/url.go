// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"net/url"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// urlReady mirrors the flag that the net/url hooks read in the runtime.
var urlReady atomic.Bool

// The declarations that the tools add to net/url set this.
var urlWoven bool

func setURLReady(ready bool) {
	urlReady.Store(ready)
	heapranges.SetURLReady(ready)
}

const urlHookPoints = 2

// EnterURL reports whether a net/url hook wraps the current call. It returns false in the call that the wrapper
// itself makes to the original function.
func EnterURL(token uint8) bool { return enterCounted(token) }

// URLUnescaped runs after net/url made out from the escaped text s. When out is s itself, it already has its
// ranges. In a new output, each byte gets the range of the byte, or of the 3 bytes of the escape, that made it.
func URLUnescaped(out, s string) {
	if !urlTransformed(out, s) {
		return
	}
	mapURLResult(out, s, false)
}

// URLEscaped runs after net/url made out, the escaped form of s. When out is s itself, it already has its
// ranges. In a new output, each byte, and the 3 bytes of each escape, get the range of the byte that made them.
func URLEscaped(out, s string) {
	if !urlTransformed(out, s) {
		return
	}
	mapURLResult(out, s, true)
}

// urlTransformed reports whether out is a new text that net/url made from a tainted s.
func urlTransformed(out, s string) bool {
	return len(out) != 0 && len(s) != 0 && stringData(out) != stringData(s) &&
		heapranges.MayHaveTaint(stringData(s), uintptr(len(s)))
}

//go:noinline
func mapURLResult(out, s string, escaped bool) {
	defer heapranges.Recover("net/url: taint ranges of a transformed text")
	if !mappable(len(out), len(s)) {
		return
	}
	var m mapping
	m.dst, m.size = stringData(out), uint32(len(out)) //nolint:gosec // mappable checked the size.
	m.src = heapranges.Input{P: stringData(s), N: uintptr(len(s))}
	m.kind, m.owner = heapranges.Immutable, heapranges.GoroutineOwner()
	if escaped {
		m.finish(mapEscaped(&m, s, out))
	} else {
		m.finish(mapUnescaped(&m, s))
	}
}

// mapUnescaped adds the segments of the text that net/url makes from the escaped text s: the 3 bytes of an
// escape give 1 byte, and each other byte gives 1 byte. It reports whether it covered all of s.
func mapUnescaped(m *mapping, s string) bool {
	// The scan reads no byte after the budget: an escape that the budget cuts is not read.
	scanned := s[:min(len(s), scanBudget)]
	offset := 0
	for offset < len(scanned) {
		used := 1
		if scanned[offset] == '%' {
			used = 3
		}
		if offset+used > len(scanned) {
			m.failed = len(scanned) == len(s)
			break
		}
		m.from(1, offset, used)
		offset += used
	}
	scannedBytes.Add(uint64(offset))
	return offset == len(s)
}

// mapEscaped adds the segments of out, the text that net/url makes when it escapes s: each byte of s gives
// itself, a "+" for a space, or the 3 bytes of its escape. The set of the bytes that net/url escapes depends on
// the part of the URL, so the scan reads which of these forms out has. It reports whether it covered all of s.
func mapEscaped(m *mapping, s, out string) bool {
	const upperhex = "0123456789ABCDEF"
	offset, at := 0, 0
	for ; offset < len(s) && offset < scanBudget && !m.failed; offset++ {
		c := s[offset]
		switch {
		// net/url escapes a "%" in each part of a URL.
		case at < len(out) && c != '%' && (out[at] == c || (c == ' ' && out[at] == '+')):
			m.from(1, offset, 1)
			at++
		case at+2 < len(out) && out[at] == '%' && out[at+1] == upperhex[c>>4] && out[at+2] == upperhex[c&15]:
			m.from(3, offset, 1)
			at += 3
		default:
			m.failed = true
		}
	}
	scannedBytes.Add(uint64(offset))
	return offset == len(s) && !m.failed
}

func init() {
	if urlWoven {
		telemetry.InstrumentedPropagation.Add(urlHookPoints)
	}
	knobs.URLHookPoints = urlHookPoints
	knobs.URLReady = urlReady.Load
	knobs.RestartURL = func(failure string) {
		setURLReady(false)
		goVersion = runtimeVersion
		if failure == "minor" {
			goVersion = func() string { return "go1.25.0" }
		}
		probeFailure = ""
		if failure != "minor" {
			probeFailure = failure
		}
		startURL()
		goVersion, probeFailure = runtimeVersion, ""
	}
	startURL()
}

// startURL turns the net/url wrappers on when the Go version is a supported one and the self-test passes.
func startURL() {
	if !urlWoven || !heapranges.Enabled() {
		return
	}
	reason := ""
	if !supportedMinor() {
		reason = "unsupported Go version " + goVersion()
	} else {
		setURLReady(true)
		if hook := probeURL(); hook != "" {
			setURLReady(false)
			reason = "self-test: the hook of " + hook + " does not work"
		}
	}
	if reason != "" {
		telemetry.HeapTaintProbeFailures.Add(1)
		instrumentation.Instance.Logger().Warn("net/url taint propagation disabled: %s", reason)
	}
}

// probeURL checks each net/url hook on a value that it labels. It returns the name of the first hook that does
// not work, or "" when all work.
func probeURL() (hook string) {
	defer func() {
		if recover() != nil {
			hook = "net/url (panic)"
		}
	}()
	value := []byte("taint%20self+test")
	p := bytesData(value)
	if !heapranges.Set(p, uintptr(len(value)), probeOrigin, heapranges.Immutable) {
		return "net/url (label)"
	}
	defer heapranges.Clear(p, uintptr(len(value)))
	text := unsafe.String(unsafe.SliceData(value), len(value)) //nolint:gosec // The value stays live through the self-test.
	check := func(name, result string) {
		if hook == "" && (probeFailure == name || !covered(result, 0, len(result))) {
			hook = name
		}
		if result != "" {
			heapranges.Clear(stringData(result), uintptr(len(result)))
		}
	}
	result, _ := url.QueryUnescape(text)
	check("unescape", result)
	check("escape", url.PathEscape(text))
	return hook
}
