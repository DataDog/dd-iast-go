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
	runtimeSetDecoderMark  func(bool)
	runtimeDecoderMark     func() bool
	// decoders holds, for each owner slot, the decoder word of the goroutine that has the decoder mark. The
	// word is only compared: it keeps nothing alive.
	decoders [MaxOwners]atomic.Uintptr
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

// decoderSlot returns the decoder record of the request owner of this goroutine, and whether this goroutine
// holds it. A goroutine with no request has no record.
func decoderSlot() (slot *atomic.Uintptr, held bool) {
	if runtimeDecoderMark == nil {
		return nil, false
	}
	owner := GoroutineOwner()
	if owner == NoOwner {
		return nil, false
	}
	return &decoders[uint64(owner)>>40&(MaxOwners-1)], runtimeDecoderMark()
}

// SwapGoroutineDecoder sets the decoder word of this goroutine, and returns the word that it replaces. The
// word names the JSON decoder whose Decode method runs on this goroutine. It is in the record of the request
// owner of the goroutine, so that the goroutine structure needs no field for it: 1 goroutine of a request holds
// the record at a time. The word stays 0 for a goroutine with no request, when another goroutine of the same
// request holds the record, and without the woven runtime.
func SwapGoroutineDecoder(decoder uintptr) uintptr {
	slot, held := decoderSlot()
	if slot == nil {
		return 0
	}
	old := uintptr(0)
	if held {
		old = slot.Load()
	}
	switch {
	case decoder == 0:
		if held {
			slot.Store(0)
			runtimeSetDecoderMark(false)
		}
	case held:
		slot.Store(decoder)
	case slot.CompareAndSwap(0, decoder):
		runtimeSetDecoderMark(true)
	}
	return old
}

// GoroutineDecoder returns the decoder word of this goroutine. The runtime removes the mark of a goroutine
// that ends: a new goroutine that gets its structure has the word 0.
func GoroutineDecoder() uintptr {
	slot, held := decoderSlot()
	if !held {
		return 0
	}
	return slot.Load()
}

// ForgetGoroutineDecoders empties the decoder records. It is for tests: the record of a goroutine that ended
// before it set its word to 0 stays, and the other goroutines of that owner slot then keep the word 0.
func ForgetGoroutineDecoders() {
	for i := range decoders {
		decoders[i].Store(0)
	}
}
