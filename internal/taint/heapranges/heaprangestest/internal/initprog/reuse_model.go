// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"fmt"
	"math"
	"runtime"
	"runtime/debug"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

const reuseModelSeed = 20261130

func verifyReuseModel(values [8]*[256]byte, model [8][32]bool, origin heapranges.Origin) bool {
	for i, value := range values {
		entry := knobs.ReadEntry(addr(value))
		if entry != 0 {
			want, got := knobs.ChainLengths(entry)
			if want == 0 || want != got {
				return false
			}
		}
		var buffer [heapranges.MaxRanges]heapranges.Range
		ranges := heapranges.Ranges(addr(value), 32, buffer[:0])
		var got [32]bool
		for _, item := range ranges {
			if item.Origin != origin || item.Marks != 0 || item.Flags != 0 || item.Off+item.Len > 32 {
				return false
			}
			for j := item.Off; j < item.Off+item.Len; j++ {
				if got[j] {
					return false
				}
				got[j] = true
			}
		}
		if got != model[i] {
			return false
		}
	}
	return true
}

func replaceModelValue(values *[8]*[256]byte, index int, origin heapranges.Origin) (bool, string) {
	p := addr(values[index])
	if !heapranges.Set(p, 32, origin, heapranges.Immutable) {
		return false, "could not label object before collection"
	}
	address := uintptr(p)
	values[index] = nil
	runtime.GC()
	allocations := make([]*[256]byte, 0, 1024)
	var replacement *[256]byte
	for i := 0; i < cap(allocations); i++ {
		value := new([256]byte)
		allocations = append(allocations, value)
		if pointerAddress(value) == address {
			replacement = value
			break
		}
	}
	reused := replacement != nil
	if replacement == nil {
		replacement = new([256]byte)
	}
	values[index] = replacement
	if heapranges.Any(addr(replacement), 32) {
		return reused, "replacement retained taint"
	}
	runtime.KeepAlive(allocations)
	return reused, ""
}

func exerciseReuseModel() string {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(16 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	if !heapranges.StartOwner(3, 5) {
		return "owner initialization failed"
	}
	origin, self := setOrigin(3, 5, 1), heapranges.OwnerOf(3, 5)
	var values [8]*[256]byte
	var model [8][32]bool
	for i := range values {
		values[i] = new([256]byte)
	}
	rng := modelRand(reuseModelSeed)
	reused := 0
	for step := 0; step < 1500; step++ {
		if step%32 == 0 {
			knobs.RefillOnce()
			knobs.ReclaimRound()
		}
		index := rng.Intn(len(values))
		start := rng.Intn(32)
		n := rng.Intn(32-start) + 1
		p := offset(addr(values[index]), start)
		switch rng.Intn(4) {
		case 0:
			if !heapranges.Set(p, uintptr(n), origin, heapranges.Immutable) {
				return fmt.Sprintf("seed %d step %d: Set failed", reuseModelSeed, step)
			}
			for i := start; i < start+n; i++ {
				model[index][i] = true
			}
		case 1:
			heapranges.Clear(p, uintptr(n))
			for i := start; i < start+n; i++ {
				model[index][i] = false
			}
		case 2:
			source := rng.Intn(len(values))
			sourceStart := rng.Intn(33 - n)
			copy(values[index][start:start+n], values[source][sourceStart:sourceStart+n])
			if !heapranges.Copy(p, offset(addr(values[source]), sourceStart), uintptr(n), heapranges.Immutable, self) {
				return fmt.Sprintf("seed %d step %d: Copy failed", reuseModelSeed, step)
			}
			copy(model[index][start:start+n], model[source][sourceStart:sourceStart+n])
		case 3:
			if step%25 == 0 {
				same, err := replaceModelValue(&values, index, origin)
				if err != "" {
					return fmt.Sprintf("seed %d step %d: %s", reuseModelSeed, step, err)
				}
				if same {
					reused++
				}
				model[index] = [32]bool{}
			}
		}
		if !verifyReuseModel(values, model, origin) {
			return fmt.Sprintf("seed %d step %d: ranges differ from model", reuseModelSeed, step)
		}
	}
	runtime.KeepAlive(values)
	if reused == 0 {
		return fmt.Sprintf("seed %d: no object address was reused", reuseModelSeed)
	}
	return ""
}
