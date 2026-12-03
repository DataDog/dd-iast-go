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
	attach         func(uint32, uint64) bool
	set            func(unsafe.Pointer, uintptr, heapranges.Origin, heapranges.Kind) heapranges.SetResult
	ranges         func(unsafe.Pointer, uintptr, []heapranges.Range) []heapranges.Range
	goroutineOwner func() heapranges.Owner
	setOwner       func(heapranges.Owner)
}

// CurrentGoroutineOwner returns the current goroutine's request owner.
func CurrentGoroutineOwner() heapranges.Owner {
	return productionBackend.goroutineOwner()
}

// SetCurrentGoroutineOwner sets the current goroutine's request owner.
func SetCurrentGoroutineOwner(owner heapranges.Owner) {
	productionBackend.setOwner(owner)
}

var productionBackend = rangeBackend{
	enabled:        heapranges.Enabled,
	start:          heapranges.StartOwner,
	end:            heapranges.EndOwner,
	attach:         heapranges.AttachSnapshotArea,
	set:            heapranges.SetLabel,
	ranges:         heapranges.Ranges,
	goroutineOwner: heapranges.GoroutineOwner,
	setOwner:       heapranges.SetGoroutineOwner,
}
