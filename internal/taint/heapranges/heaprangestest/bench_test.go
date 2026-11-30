// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"slices"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

var benchmarkResult bool
var benchmarkRanges []heapranges.Range
var benchmarkObjects [2]*[64]byte

func requireTracking(b *testing.B) {
	b.Helper()
	if !heapranges.Enabled() {
		b.Skip("requires heap taint tracking to be enabled")
	}
}

func BenchmarkQuickCheck(b *testing.B) {
	requireTracking(b)
	for _, size := range []int{16, 4096, 1 << 20} {
		b.Run(fmt.Sprintf("size_%d", size), func(b *testing.B) {
			clean, tainted := make([]byte, size), make([]byte, size)
			cleanPtr, taintedPtr := addr(&clean[0]), addr(&tainted[0])
			last := unsafe.Add(taintedPtr, size-1)
			if !heapranges.Set(last, 1, 1, heapranges.Immutable) || heapranges.MayHaveTaint(cleanPtr, 1) || !heapranges.MayHaveTaint(taintedPtr, 1) || heapranges.Any(taintedPtr, 1) || !heapranges.Any(last, 1) {
				b.Fatal("could not prepare clean and tainted inputs")
			}
			var ranges [heapranges.MaxRanges]heapranges.Range
			if got := heapranges.Ranges(last, 1, ranges[:0]); len(got) != 1 || got[0].Origin != 1 {
				b.Fatal("tainted input has no origin")
			}
			for _, tc := range []struct {
				name string
				p    unsafe.Pointer
			}{
				{"clean_object", cleanPtr},
				{"clean_slice", taintedPtr},
				{"tainted_slice", last},
			} {
				b.Run(tc.name, func(b *testing.B) {
					var got bool
					var found []heapranges.Range
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						got = heapranges.MayHaveTaint(tc.p, 1)
						if got {
							got = heapranges.Any(tc.p, 1)
							if got {
								found = heapranges.Ranges(tc.p, 1, ranges[:0])
							}
						}
					}
					benchmarkResult, benchmarkRanges = got, found
				})
			}
			runtime.KeepAlive(clean)
			runtime.KeepAlive(tainted)
		})
	}
}

func BenchmarkSet(b *testing.B) {
	requireTracking(b)
	b.StopTimer()
	value := new([64]byte)
	benchmarkObjects[0] = value
	defer func() { benchmarkObjects[0] = nil }()
	p := addr(value)
	for i := 0; i < b.N; i++ {
		heapranges.Clear(p, 64)
		knobs.ReclaimRound()
		b.StartTimer()
		ok := heapranges.Set(p, 64, 1, heapranges.Immutable)
		b.StopTimer()
		if !ok {
			b.Fatalf("Set failed at iteration %d; gate=%d entry=%d", i, knobs.Gate(), knobs.ReadEntry(p))
		}
	}
	runtime.KeepAlive(value)
}

func BenchmarkCopy(b *testing.B) {
	requireTracking(b)
	b.StopTimer()
	source, dest := new([64]byte), new([64]byte)
	benchmarkObjects = [2]*[64]byte{source, dest}
	defer func() { benchmarkObjects = [2]*[64]byte{} }()
	sp, dp := addr(source), addr(dest)
	if !heapranges.Set(sp, 64, 1, heapranges.Immutable) {
		b.Fatalf("could not prepare source; gate=%d entry=%d", knobs.Gate(), knobs.ReadEntry(sp))
	}
	for i := 0; i < b.N; i++ {
		heapranges.Clear(dp, 64)
		knobs.ReclaimRound()
		b.StartTimer()
		ok := heapranges.Copy(dp, sp, 64, heapranges.Immutable, heapranges.NoOwner)
		b.StopTimer()
		if !ok || !heapranges.Any(dp, 64) {
			b.Fatalf("Copy failed at iteration %d: ok=%t gate=%d src=%d dst=%d", i, ok, knobs.Gate(), knobs.ReadEntry(sp), knobs.ReadEntry(dp))
		}
	}
	runtime.KeepAlive(source)
	runtime.KeepAlive(dest)
}

func BenchmarkSweepHookDeadSpan(b *testing.B) {
	requireTracking(b)
	b.StopTimer()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	knobs.PauseReclaimer(true)
	defer knobs.PauseReclaimer(false)
	defer knobs.ReclaimRound()
	var entries [1024]uint32
	for i := 0; i < b.N; i++ {
		knobs.ReclaimRound()
		if !knobs.SweepFixtureReset() {
			b.Fatal("sweep fixture cannot be reset")
		}
		retired, lost := knobs.RetireTotals()
		b.StartTimer()
		knobs.SweepFixtureRun()
		b.StopTimer()
		r, l := knobs.RetireTotals()
		if base := knobs.SweepFixtureEntries(&entries); base != 0 || r-retired != 1024 || l != lost || slices.ContainsFunc(entries[:], func(e uint32) bool { return e != 0 }) {
			b.Fatalf("sweep fixture: base=%#x retired=%d lost=%d", base, r-retired, l-lost)
		}
	}
	b.ReportMetric(1024, "objects/op")
}
