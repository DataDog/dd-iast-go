// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package knobs exposes test hooks for the propagation wrappers.
package knobs

var (
	// Ready reports whether the io.ReadAll wrapper is on.
	Ready func() bool
	// FailSelfTest runs the self-test of io.ReadAll again with a forced failure.
	FailSelfTest func()
	// Claims returns the number of io.ReadAll calls that took an observer.
	Claims func() uint64
	// FreeObservers returns the number of observers that no io.ReadAll call holds.
	FreeObservers func() int
	// HoldObservers takes every free observer until release runs.
	HoldObservers func() (release func())
	// FmtReady reports whether the fmt wrappers are on.
	FmtReady func() bool
	// RestartFmt runs the start checks of the fmt wrappers again. A failure of "layout" makes the layout check
	// fail, "minor" gives an unsupported Go version, and another value that is not empty makes the self-test of
	// that hook fail.
	RestartFmt func(failure string)
	// ScannedBytes returns the number of input bytes that the mapped wrappers read again.
	ScannedBytes func() uint64
	// FailFmtAnalysis makes the range work of the fmt wrappers panic at its n-th next call. 0 stops it.
	FailFmtAnalysis func(n int64)
	// PendingFmtFailure returns the number of calls that remain before the failure of FailFmtAnalysis.
	PendingFmtFailure func() int64
	// ProbeFmt runs the self-test of the fmt wrappers again, with no log line. It returns the name of the hook
	// that does not work, or "".
	ProbeFmt func() string

	// FmtHookPoints, StringsHookPoints, BytesHookPoints, StrconvHookPoints, URLHookPoints and ReaderHookPoints
	// are the numbers of functions that the rules hook in each package. The readers of bufio, of bytes and of
	// strings have 1 number.
	FmtHookPoints, StringsHookPoints, BytesHookPoints, StrconvHookPoints, URLHookPoints, ReaderHookPoints uint64
	// StrconvReady reports whether the strconv wrappers are on.
	StrconvReady func() bool
	// RestartStrconv runs the start checks of the strconv wrappers again. A failure of "minor" gives an
	// unsupported Go version, and another value that is not empty makes the self-test of that hook fail.
	RestartStrconv func(failure string)
	// URLReady reports whether the net/url wrappers are on.
	URLReady func() bool
	// RestartURL is RestartStrconv for the net/url wrappers.
	RestartURL func(failure string)
	// ReadersReady reports whether the reader wrappers of bufio, of bytes and of strings are on.
	ReadersReady func() (bufio, bytes, strings bool)
	// RestartReaders runs the start checks of the reader wrappers again. A failure of "layout" makes the layout
	// checks fail, "minor" gives an unsupported Go version, and another value that is not empty makes the
	// self-test of that hook fail.
	RestartReaders func(failure string)
	// FailReaderAnalysis makes the range work of the reader wrappers panic at its n-th next call. 0 stops it.
	FailReaderAnalysis func(n int64)
	// PendingReaderFailure returns the number of calls that remain before the failure of FailReaderAnalysis.
	PendingReaderFailure func() int64
)

var (
	// StringsReady reports whether the strings wrappers are on.
	StringsReady func() bool
	// BytesReady reports whether the bytes wrappers are on.
	BytesReady func() bool
	// RestartStrings runs the start checks of the strings wrappers again, with the failure of RestartFmt.
	RestartStrings func(failure string)
	// RestartBytes runs the start checks of the bytes wrappers again, with the failure of RestartFmt.
	RestartBytes func(failure string)
)
