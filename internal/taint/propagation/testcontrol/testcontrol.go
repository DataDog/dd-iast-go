// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package testcontrol gives tests outside the propagation packages the controls of the text wrappers that they
// need. It is for tests only: production code must not import it.
package testcontrol

import "github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"

// FmtReady reports whether the fmt wrappers are on.
func FmtReady() bool { return knobs.FmtReady != nil && knobs.FmtReady() }

// ScannedBytes returns the number of input bytes that the mapped wrappers read again.
func ScannedBytes() uint64 {
	if knobs.ScannedBytes == nil {
		return 0
	}
	return knobs.ScannedBytes()
}

// FailFmtAnalysis makes the range work of the fmt wrappers panic at its n-th next call. 0 stops it.
func FailFmtAnalysis(n int64) {
	if knobs.FailFmtAnalysis != nil {
		knobs.FailFmtAnalysis(n)
	}
}

// ProbeFmt runs the self-test of the fmt wrappers again, with no log line, and leaves the wrappers on only when
// it passes. It returns the name of the hook that does not work, or "".
func ProbeFmt() string {
	if knobs.ProbeFmt == nil {
		return ""
	}
	return knobs.ProbeFmt()
}

// ReadersReady reports whether the reader wrappers of bufio, of bytes and of strings are all on.
func ReadersReady() bool {
	if knobs.ReadersReady == nil {
		return false
	}
	bufio, bytes, strings := knobs.ReadersReady()
	return bufio && bytes && strings
}

// RestartWrappers runs the start checks of the wrappers of fmt, strings, bytes, strconv, net/url and
// encoding/json, and of the reader wrappers, again. It reports whether all these wrappers are on. A failure of "layout" makes the layout
// checks fail, and "minor" gives an unsupported Go version. The wrappers of strconv and of net/url have no
// layout check: each failure gives them an unsupported Go version.
func RestartWrappers(failure string) bool {
	if knobs.RestartFmt == nil {
		return false
	}
	knobs.RestartFmt(failure)
	knobs.RestartStrings(failure)
	knobs.RestartBytes(failure)
	knobs.RestartReaders(failure)
	knobs.RestartJSON(failure)
	if failure != "" {
		failure = "minor"
	}
	knobs.RestartStrconv(failure)
	knobs.RestartURL(failure)
	return WrappersReady()
}

// WrappersReady reports whether the wrappers of fmt, strings, bytes, strconv, net/url and encoding/json, and
// the reader wrappers, are all on.
func WrappersReady() bool {
	return knobs.FmtReady != nil && knobs.FmtReady() && knobs.StringsReady() && knobs.BytesReady() && ReadersReady() && knobs.StrconvReady() && knobs.URLReady() && knobs.JSONReady()
}

// StopReadAll makes the self-test of the io.ReadAll wrapper fail, which turns the wrapper off. No control turns
// it on again. It reports whether the wrapper was on.
func StopReadAll() bool {
	if knobs.Ready == nil || !knobs.Ready() {
		return false
	}
	knobs.FailSelfTest()
	return !knobs.Ready()
}
