// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"encoding/json"
	"os"
	"runtime"
	"runtime/debug"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

type allocationResult struct {
	Allocs float64
	Bytes  uint64
}

func measureAllocations(fn func()) allocationResult {
	// Runtime allocation counters include work from other goroutines.
	best := allocationResult{Allocs: -1, Bytes: ^uint64(0)}
	for sample := 0; sample < 7; sample++ {
		allocs := testing.AllocsPerRun(100, fn)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for i := 0; i < 100; i++ {
			fn()
		}
		runtime.ReadMemStats(&after)
		bytes := (after.TotalAlloc - before.TotalAlloc) / 100
		if best.Allocs < 0 || allocs < best.Allocs {
			best.Allocs = allocs
		}
		if bytes < best.Bytes {
			best.Bytes = bytes
		}
	}
	return best
}

func checkAllocations(mode string) {
	runtime.GOMAXPROCS(1)
	debug.SetGCPercent(-1)
	if knobs.SetGate != nil {
		switch mode {
		case "off":
			knobs.SetGate(2)
		case "armed":
			knobs.SetGate(0)
		case "live":
			knobs.SetGate(1)
		default:
			os.Exit(20)
		}
	}
	sourceBytes = make([]byte, 64)
	for i := range sourceBytes {
		sourceBytes[i] = 'a'
	}
	sourceRunes = make([]rune, 64)
	for i := range sourceRunes {
		sourceRunes[i] = 'a'
	}
	s := string(sourceBytes)
	operations := []struct {
		name string
		fn   func()
	}{
		{"concat", func() { concat(s, s) }},
		{"concatbytes", func() { concatBytes(s, s) }},
		{"bytestostring", func() { bytesToString(sourceBytes) }},
		{"stringtobytes", func() { stringToBytes(s) }},
		{"stringtorunes", func() { stringToRunes(s) }},
		{"runestostring", func() { runesToString(sourceRunes) }},
		{"grow", func() { grow(sourceBytes[:len(sourceBytes):len(sourceBytes)]) }},
		{"growbuf", func() { growBuffer(sourceBytes[:2:2]) }},
	}
	results := make(map[string]allocationResult, len(operations))
	for _, op := range operations {
		results[op.name] = measureAllocations(op.fn)
	}
	if json.NewEncoder(os.Stdout).Encode(results) != nil {
		os.Exit(21)
	}
}
