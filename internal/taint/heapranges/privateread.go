// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"sync/atomic"
	"unsafe"
)

var (
	runtimeSetPrivateRead  func()
	runtimeTakePrivateRead func() bool
	// privateReads holds, for each owner slot, the address of the reader whose next read writes into an array
	// that a decoder allocated for itself. The address is only compared: it keeps nothing alive.
	privateReads [MaxOwners]atomic.Uintptr
)

func privateReadSlot() *atomic.Uintptr {
	owner := GoroutineOwner()
	if owner == NoOwner {
		return nil
	}
	return &privateReads[uint64(owner)>>40&(MaxOwners-1)]
}

// ExpectPrivateRead records that the next call of this goroutine to the Read method of reader writes into an
// array that only instrumented code can write. The caller must call EndPrivateRead when that call returned or
// panicked. It reports whether the record was made.
func ExpectPrivateRead(reader unsafe.Pointer) bool {
	if runtimeSetPrivateRead == nil || reader == nil {
		return false
	}
	slot := privateReadSlot()
	if slot == nil || !slot.CompareAndSwap(0, uintptr(reader)) {
		return false
	}
	runtimeSetPrivateRead()
	return true
}

// TakePrivateRead consumes the record of ExpectPrivateRead of this goroutine when it names reader: the hook of
// a source then labels the bytes of this read with the Private kind. A record that names another reader stays:
// that reader gave its destination to the reader of this call.
func TakePrivateRead(reader unsafe.Pointer) bool {
	if runtimeTakePrivateRead == nil || reader == nil {
		return false
	}
	slot := privateReadSlot()
	// The record of the slot is the one of this goroutine only when this goroutine has the mark.
	if slot == nil || slot.Load() != uintptr(reader) || !runtimeTakePrivateRead() {
		return false
	}
	slot.Store(0)
	return true
}

// EndPrivateRead removes the record of ExpectPrivateRead of this goroutine. It reports whether no source
// consumed the record.
func EndPrivateRead() bool {
	if runtimeTakePrivateRead == nil || !runtimeTakePrivateRead() {
		return false
	}
	if slot := privateReadSlot(); slot != nil {
		slot.Store(0)
	}
	return true
}
