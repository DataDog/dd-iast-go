// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"fmt"
	"strconv"
	"strings"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/testcontrol"
)

var quotedValue []byte

// exerciseQuoteBudget formats a tainted value of 1 MiB with %q. The quoted forms of its runes have 1, 2, 4, 6
// and 10 bytes, so the wrapper must read the value again to find the place of each rune in the output.
func exerciseQuoteBudget() string {
	if !heapranges.Enabled() || !testcontrol.FmtReady() {
		return "the fmt wrappers are off"
	}
	const (
		unit       = "a\"\n\x00\u00ad\u00e9\U000e0001"
		quotedUnit = 1 + 2 + 2 + 4 + 6 + 2 + 10
		budget     = 64 << 10
	)
	quotedValue = []byte(strings.Repeat(unit, 1<<20/len(unit)+1))
	text := unsafe.String(unsafe.SliceData(quotedValue), len(quotedValue))                                                  //nolint:gosec // The value is a global variable.
	if !heapranges.Set(unsafe.Pointer(unsafe.SliceData(quotedValue)), uintptr(len(quotedValue)), 1, heapranges.Immutable) { //nolint:gosec // The value is a global variable.
		return "cannot label the value"
	}
	before := testcontrol.ScannedBytes()
	quoted := fmt.Sprintf("%q", text)
	scanned := testcontrol.ScannedBytes() - before
	if quoted != strconv.Quote(text) {
		return "the text is not the text of strconv.Quote"
	}
	// The budget ends after the first 4 runes of a unit: the next rune has 2 bytes. 2 wrappers read the value: the
	// wrapper of strconv.AppendQuote, which fmt calls, and the wrapper of fmt.
	if scanned != 2*budget {
		return fmt.Sprintf("the wrappers read %d bytes of the value again, want %d", scanned, 2*budget)
	}
	mapped := uint32(1 + budget/len(unit)*quotedUnit + 1 + 2 + 2 + 4)
	covered := uint32(1)
	for _, r := range heapranges.Ranges(unsafe.Pointer(unsafe.StringData(quoted)), uintptr(len(quoted)), nil) { //nolint:gosec // The result stays live through the loop.
		known := r.Origin&(1<<40-1) != 0
		if r.Off != covered || known != (r.Off < mapped) || (known && (r.Origin != 1 || r.Off+r.Len > mapped)) {
			return fmt.Sprintf("range %+v after %d bytes, with %d mapped bytes", r, covered, mapped)
		}
		covered += r.Len
	}
	if int(covered) != len(quoted) {
		return fmt.Sprintf("the ranges cover %d bytes of %d", covered, len(quoted))
	}
	return ""
}
