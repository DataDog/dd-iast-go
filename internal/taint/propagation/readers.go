// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// readerReady mirrors the flag that the hooks of the bufio, bytes and strings readers read in the runtime. The
// flag is on when the wrappers of 1 package or more are on.
var readerReady atomic.Bool

// The wrappers of each package can be off alone: its layout check and its self-test are separate.
var bufioOn, bytesReaderOn, stringsReaderOn atomic.Bool

// The declarations that the tools add to bufio, bytes and strings set these.
var bufioWoven, bytesReaderWoven, stringsReaderWoven bool

// These are written before the wrappers of their package are turned on, and not after.
var (
	bufioFields         bufioLayout
	bytesReaderFields   sliceReaderLayout
	stringsReaderFields sliceReaderLayout
)

// readerAnalysisFailure makes the range work of a reader hook panic when it counts down to 0, for tests.
var readerAnalysisFailure atomic.Int64

func setReaderReady() {
	ready := bufioOn.Load() || bytesReaderOn.Load() || stringsReaderOn.Load()
	readerReady.Store(ready)
	heapranges.SetReaderReady(ready)
}

func failReaderAnalysis() {
	if readerAnalysisFailure.Load() != 0 && readerAnalysisFailure.Add(-1) == 0 {
		panic("forced failure of the range work of a reader")
	}
}

// taintCanAppear reports whether a call that reads from an io.Reader can give tainted bytes. Taint tracking can
// become active during the call of a goroutine that has a request.
func taintCanAppear() bool {
	return heapranges.Enabled() || (heapranges.Armed() && heapranges.GoroutineOwner() != heapranges.NoOwner)
}

// countReaderCall counts 1 call of a hooked reader function in a request that is analyzed, with or without
// taint. The call that a wrapper makes to the original function has the bypass token, and is not counted.
func countReaderCall() {
	if heapranges.GoroutineOwner() != heapranges.NoOwner && heapranges.Enabled() {
		telemetry.ExecutedPropagation.Add(1)
	}
}

//go:noinline
func clearReaderRanges(p unsafe.Pointer, size int) {
	defer heapranges.Recover("readers: clear of the taint ranges")
	failReaderAnalysis()
	heapranges.Clear(p, uintptr(size))
}

// copyReaderRanges gives the size bytes at dst, which the application can write, the ranges of the bytes at src.
//
//go:noinline
func copyReaderRanges(dst, src unsafe.Pointer, size int) {
	defer heapranges.Recover("readers: copy of the taint ranges")
	failReaderAnalysis()
	heapranges.Copy(dst, src, uintptr(size), heapranges.Exposed, heapranges.GoroutineOwner())
}

// content is the first 2 words of a string or of a slice of bytes.
type content struct {
	data unsafe.Pointer
	size int
}

// enterSliceReader reports whether a hook of a bytes.Reader or a strings.Reader wraps the current call, which
// copies into the size bytes at p. It returns false in the call that the wrapper itself makes to the original
// function, and when neither the content of the reader nor the destination can have a range. A nil reader is
// not wrapped: the original function decides if it reads its receiver.
func enterSliceReader(token uint8, on *atomic.Bool, layout *sliceReaderLayout, r, p unsafe.Pointer, size int) bool {
	if heapranges.TakeGoroutineToken(token) || !on.Load() {
		return false
	}
	countReaderCall()
	if r == nil || size <= 0 || !heapranges.Enabled() {
		return false
	}
	source := *(*content)(unsafe.Add(r, layout.s))
	if (source.size == 0 || !heapranges.MayHaveTaint(source.data, uintptr(source.size))) && !heapranges.MayHaveTaint(p, uintptr(size)) {
		return false
	}
	heapranges.SetGoroutineToken(token)
	return true
}

// sliceReaderCopied runs after the reader copied n bytes of its content, from the offset off, to p.
func sliceReaderCopied(layout *sliceReaderLayout, r unsafe.Pointer, off int64, p unsafe.Pointer, n int) {
	source := *(*content)(unsafe.Add(r, layout.s))
	if n <= 0 || off < 0 || off > int64(source.size)-int64(n) {
		return
	}
	copyReaderRanges(p, unsafe.Add(source.data, int(off)), n)
}

// EnterBytesReader is the entry check of the hooks of (*bytes.Reader).Read and ReadAt. See enterSliceReader.
func EnterBytesReader(token uint8, r, p unsafe.Pointer, size int) bool {
	return enterSliceReader(token, &bytesReaderOn, &bytesReaderFields, r, p, size)
}

// BytesReaderOffset returns the read offset of the bytes.Reader r.
func BytesReaderOffset(r unsafe.Pointer) int64 {
	return *(*int64)(unsafe.Add(r, bytesReaderFields.i))
}

// BytesReaderCopied runs after the bytes.Reader r copied n bytes of its content, from the offset off, to p.
func BytesReaderCopied(r unsafe.Pointer, off int64, p unsafe.Pointer, n int) {
	sliceReaderCopied(&bytesReaderFields, r, off, p, n)
}

// EnterStringsReader is the entry check of the hooks of (*strings.Reader).Read and ReadAt. See enterSliceReader.
func EnterStringsReader(token uint8, r, p unsafe.Pointer, size int) bool {
	return enterSliceReader(token, &stringsReaderOn, &stringsReaderFields, r, p, size)
}

// StringsReaderOffset returns the read offset of the strings.Reader r.
func StringsReaderOffset(r unsafe.Pointer) int64 {
	return *(*int64)(unsafe.Add(r, stringsReaderFields.i))
}

// StringsReaderCopied runs after the strings.Reader r copied n bytes of its content, from the offset off, to p.
func StringsReaderCopied(r unsafe.Pointer, off int64, p unsafe.Pointer, n int) {
	sliceReaderCopied(&stringsReaderFields, r, off, p, n)
}

func init() {
	knobs.ReadersReady = func() (bufio, bytes, strings bool) {
		return readerReady.Load() && bufioOn.Load(), readerReady.Load() && bytesReaderOn.Load(), readerReady.Load() && stringsReaderOn.Load()
	}
	knobs.RestartReaders = func(failure string) {
		layoutFailure = failure == "layout"
		goVersion = runtimeVersion
		if failure == "minor" {
			goVersion = func() string { return "go1.25.0" }
		}
		probeFailure = ""
		if failure != "layout" && failure != "minor" {
			probeFailure = failure
		}
		startReaders()
	}
	knobs.FailReaderAnalysis = readerAnalysisFailure.Store
	knobs.PendingReaderFailure = readerAnalysisFailure.Load
}
