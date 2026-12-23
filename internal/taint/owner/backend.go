// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

type rangeBackend struct {
	enabled        func() bool
	start          func(uint32, uint64) bool
	end            func(uint32, uint64) bool
	tainted        func(uint32) uint64
	attach         func(uint32, uint64) bool
	set            func(unsafe.Pointer, uintptr, heapranges.Origin, heapranges.Kind) heapranges.SetResult
	clear          func(unsafe.Pointer, uintptr)
	mayHaveTaint   func(unsafe.Pointer, uintptr) bool
	ranges         func(unsafe.Pointer, uintptr, []heapranges.Range) []heapranges.Range
	goroutineOwner func() heapranges.Owner
	setOwner       func(heapranges.Owner)
}

var productionBackend = rangeBackend{
	enabled:        heapranges.Enabled,
	start:          heapranges.StartOwner,
	end:            heapranges.EndOwner,
	tainted:        heapranges.TakeOwnerTainted,
	attach:         heapranges.AttachSnapshotArea,
	set:            heapranges.SetLabel,
	clear:          heapranges.Clear,
	mayHaveTaint:   heapranges.MayHaveTaint,
	ranges:         heapranges.Ranges,
	goroutineOwner: heapranges.GoroutineOwner,
	setOwner:       heapranges.SetGoroutineOwner,
}
