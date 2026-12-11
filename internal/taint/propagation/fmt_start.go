// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"fmt"
	"reflect"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// fmtHookPoints is the number of functions of fmt that the rules hook.
const fmtHookPoints = 6

func init() {
	if fmtWoven {
		telemetry.InstrumentedPropagation.Add(fmtHookPoints)
	}
	startFmt()
}

// startFmt turns the fmt wrappers on when the Go version is a supported one, the fields of fmt are the expected
// ones, and the self-test passes.
func startFmt() {
	if !fmtWoven || !heapranges.Enabled() {
		return
	}
	reason := ""
	if !supportedMinor() {
		reason = "unsupported Go version " + goVersion()
	} else if layout, ok := probeFmtLayout(); !ok {
		reason = "the fields of the fmt printer changed"
	} else {
		fmtFields = layout
		setFmtReady(true)
		if hook := probeFmt(); hook != "" {
			setFmtReady(false)
			reason = "self-test: the hook of " + hook + " does not work"
		}
	}
	if reason != "" {
		telemetry.HeapTaintProbeFailures.Add(1)
		instrumentation.Instance.Logger().Warn("fmt taint propagation disabled: %s", reason)
	}
}

// bufferProbe is a Formatter that records where the buffer of the printer is.
type bufferProbe struct{ array *unsafe.Pointer }

func (p bufferProbe) Format(state fmt.State, _ rune) {
	// The fmt.State of a Formatter is the printer: the layout check proved it.
	buf := *(*[]byte)(unsafe.Add(reflect.ValueOf(state).UnsafePointer(), fmtFields.printerBuf))
	*p.array = unsafe.Pointer(unsafe.SliceData(buf))
}

// covered reports whether each byte of s[from:to] is in a range, and the byte before and the byte after are not.
func covered(s string, from, to int) bool {
	var storage [heapranges.MaxRanges]heapranges.Range
	at, before, after := uint32(from), false, false //nolint:gosec // The offsets are small.
	for _, r := range heapranges.Ranges(unsafe.Pointer(unsafe.StringData(s)), uintptr(len(s)), storage[:0]) {
		if r.Off <= at && at < r.Off+r.Len {
			at = r.Off + r.Len
		}
		before = before || (from > 0 && r.Off < uint32(from) && uint32(from) <= r.Off+r.Len) //nolint:gosec // The offsets are small.
		after = after || (r.Off <= uint32(to) && uint32(to) < r.Off+r.Len)                   //nolint:gosec // The offsets are small.
	}
	return at >= uint32(to) && !before && !after //nolint:gosec // The offsets are small.
}

// probeOrigin is the label of the self-test value. It has no owner generation, so it names no request: a range
// that the self-test leaves behind can never give a finding.
const probeOrigin heapranges.Origin = 1 << 54

// probeFmt checks each fmt hook on a value that it labels. It returns the name of the first hook that does not
// work, or "" when all work.
func probeFmt() (hook string) {
	defer func() {
		if recover() != nil {
			hook = "fmt (panic)"
		}
	}()
	const size = 16
	value := []byte("taint \x00self-test")
	p := unsafe.Pointer(unsafe.SliceData(value))
	if !heapranges.Set(p, size, probeOrigin, heapranges.Immutable) {
		return "fmt (label)"
	}
	defer heapranges.Clear(p, size)
	text := unsafe.String(unsafe.SliceData(value), size)
	check := func(name, result string, from, to int) {
		if hook == "" && (probeFailure == name || !covered(result, from, to)) {
			hook = name
		}
	}
	// forget removes the ranges of a result, and of the printer buffer that made it. A printer whose free hook is
	// missing goes back to the pool of fmt with its ranges, and the next format that gets it would copy them.
	forget := func(result string, array unsafe.Pointer) {
		heapranges.Clear(unsafe.Pointer(unsafe.StringData(result)), uintptr(len(result)))
		if array != nil {
			heapranges.Clear(array, uintptr(len(result)))
		}
	}
	var array unsafe.Pointer
	// A padding that is larger than a pooled buffer makes fmt move its buffer.
	result := fmt.Sprintf("%s%66000s%v", text, "", bufferProbe{array: &array})
	padded := covered(result, 0, size)
	forget(result, array)
	array = nil
	result = fmt.Sprintf("<%s|%s|%x|%q>%v", text, value, text, text, bufferProbe{array: &array})
	check("(*buffer).writeString", result, 1, 1+size)
	check("(*buffer).write", result, 2+size, 2+2*size)
	check("(*fmt).fmtSbx", result, 3+2*size, 3+4*size)
	check("(*fmt).fmtQ", result, 5+4*size, len(result)-2)
	if hook == "" && (probeFailure == "(*pp).free" || array == nil || heapranges.Any(array, uintptr(len(result)))) {
		hook = "(*pp).free"
	}
	forget(result, array)
	// This result is the last one: a missing hook of (*buffer).writeString fails it too.
	if hook == "" && (probeFailure == "(*fmt).writePadding" || !padded) {
		hook = "(*fmt).writePadding"
	}
	return hook
}
