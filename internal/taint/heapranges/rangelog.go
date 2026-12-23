// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"runtime"
	"unsafe"
)

// RangeLog holds the ranges of the pieces of an output, by output offset.
// It keeps no reference to the memory that it recorded. The zero value is empty.
type RangeLog struct {
	ranges [64]writeRange
	kinds  [64]uint8
	count  uint32
	_      uint32
	full   uint64
}

var (
	_                      [1616 - unsafe.Sizeof(RangeLog{})]byte
	_                      [unsafe.Sizeof(RangeLog{}) - 1616]byte
	_                      [1536 - unsafe.Offsetof(RangeLog{}.kinds)]byte
	_                      [unsafe.Offsetof(RangeLog{}.kinds) - 1536]byte
	_                      [1600 - unsafe.Offsetof(RangeLog{}.count)]byte
	_                      [unsafe.Offsetof(RangeLog{}.count) - 1600]byte
	_                      [1608 - unsafe.Offsetof(RangeLog{}.full)]byte
	_                      [unsafe.Offsetof(RangeLog{}.full) - 1608]byte
	runtimeRecordRanges    func(unsafe.Pointer, unsafe.Pointer, uintptr, uint64, unsafe.Pointer)
	runtimeApplyRanges     func(unsafe.Pointer, unsafe.Pointer, uintptr, Kind, Owner, unsafe.Pointer) bool
	runtimeDroppedWrites   func() uint64
	runtimeSetReadAllReady func(bool)
	runtimeSetFmtReady     func(bool)
	runtimeSetStringsReady func(bool)
	runtimeSetBytesReady   func(bool)
	runtimeSetStrconvReady func(bool)
	runtimeSetURLReady     func(bool)
	runtimeSetReaderReady  func(bool)
	runtimeSetJSONReady    func(bool)
	runtimeSetJSONV2Ready  func(bool)
)

var (
	runtimeSetExecutedCount  func(bool)
	runtimeExecutedLowerings func() uint64
	runtimeTakeOwnerTainted  func(uint32) uint64
)

// Reset empties the log.
func (log *RangeLog) Reset() {
	log.count, log.full = 0, 0
}

// Stop makes the log record nothing more: the output bytes from offset at have unknown ranges.
func (log *RangeLog) Stop(at uint64) {
	if log.full == 0 {
		log.full = min(at, 1<<32-1) + 1
	}
}

// Private reports whether the log has 1 range or more, and each of its ranges was recorded from memory that
// only instrumented code can write.
func (log *RangeLog) Private() bool {
	if log.count == 0 || log.full != 0 {
		return false
	}
	for _, kind := range log.kinds[:min(int(log.count), len(log.kinds))] {
		if Kind(kind) != Private {
			return false
		}
	}
	return true
}

// Record adds the ranges of the n bytes at p as the output bytes that start at offset at.
// It does not read the bytes at p.
func (log *RangeLog) Record(p unsafe.Pointer, n uintptr, at uint64) {
	if runtimeRecordRanges == nil {
		return
	}
	var work [64]writeRange
	runtimeRecordRanges(noescape(unsafe.Pointer(log)), noescape(p), n, at, noescape(unsafe.Pointer(&work[0]))) //nolint:gosec // The runtime uses scratch space only during the call.
	runtime.KeepAlive(log)
	runtime.KeepAlive(p)
}

// Apply replaces the ranges of the n bytes at dst with the recorded ranges, after the bytes were written.
// It reports whether the ranges of dst are now those of the log.
func (log *RangeLog) Apply(dst unsafe.Pointer, n uintptr, kind Kind, self Owner) bool {
	if runtimeApplyRanges == nil {
		return false
	}
	var work [6][65]writeRange
	ok := runtimeApplyRanges(noescape(unsafe.Pointer(log)), noescape(dst), n, kind, self, noescape(unsafe.Pointer(&work[0][0]))) //nolint:gosec // The runtime uses scratch space only during the call.
	runtime.KeepAlive(log)
	runtime.KeepAlive(dst)
	return ok
}

// DroppedWrites returns the number of write operations that lost labels because the store had no free range
// record or the thread had no processor.
func DroppedWrites() uint64 {
	if runtimeDroppedWrites == nil {
		return 0
	}
	return runtimeDroppedWrites()
}

// SetExecutedCount turns the count of the runtime hook invocations on or off. The count has a cost on each
// string and slice operation of a request, so it is on only when the telemetry reports it.
func SetExecutedCount(on bool) {
	if runtimeSetExecutedCount != nil {
		runtimeSetExecutedCount(on)
	}
}

// ExecutedLowerings returns the number of runtime hook invocations in goroutines that have a request owner,
// while the count is on. It never resets.
func ExecutedLowerings() uint64 {
	if runtimeExecutedLowerings == nil {
		return 0
	}
	return runtimeExecutedLowerings()
}

// TakeOwnerTainted returns the number of memory objects that got their first taint range for the request
// owner of the slot since the last call, and sets that number to 0.
func TakeOwnerTainted(slot uint32) uint64 {
	if runtimeTakeOwnerTainted == nil {
		return 0
	}
	return runtimeTakeOwnerTainted(slot)
}

// SetReadAllReady turns the woven io.ReadAll hook on or off. The hook reads this flag in the runtime, where it
// is valid before any package is initialized.
func SetReadAllReady(ready bool) {
	if runtimeSetReadAllReady != nil {
		runtimeSetReadAllReady(ready)
	}
}

// SetFmtReady turns the woven fmt hooks on or off.
func SetFmtReady(ready bool) {
	if runtimeSetFmtReady != nil {
		runtimeSetFmtReady(ready)
	}
}

// SetStringsReady turns the woven strings hooks on or off.
func SetStringsReady(ready bool) {
	if runtimeSetStringsReady != nil {
		runtimeSetStringsReady(ready)
	}
}

// SetBytesReady turns the woven bytes hooks on or off.
func SetBytesReady(ready bool) {
	if runtimeSetBytesReady != nil {
		runtimeSetBytesReady(ready)
	}
}

// SetStrconvReady turns the woven strconv hooks on or off.
func SetStrconvReady(ready bool) {
	if runtimeSetStrconvReady != nil {
		runtimeSetStrconvReady(ready)
	}
}

// SetURLReady turns the woven net/url hooks on or off.
func SetURLReady(ready bool) {
	if runtimeSetURLReady != nil {
		runtimeSetURLReady(ready)
	}
}

// SetReaderReady turns the woven hooks of the bufio, bytes and strings readers on or off.
func SetReaderReady(ready bool) {
	if runtimeSetReaderReady != nil {
		runtimeSetReaderReady(ready)
	}
}

// SetJSONReady turns the woven encoding/json hooks on or off.
func SetJSONReady(ready bool) {
	if runtimeSetJSONReady != nil {
		runtimeSetJSONReady(ready)
	}
}

// SetJSONV2Ready turns the woven hooks of the second implementation of encoding/json on or off.
func SetJSONV2Ready(ready bool) {
	if runtimeSetJSONV2Ready != nil {
		runtimeSetJSONV2Ready(ready)
	}
}
