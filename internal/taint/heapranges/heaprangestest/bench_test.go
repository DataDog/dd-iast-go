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

var loweringBytes []byte
var loweringRunes []rune
var loweringString string
var loweringCapacity int

//go:noinline
func benchmarkConcat(a, b string) { loweringString = a + b }

//go:noinline
func benchmarkConcatBytes(a, b string) { loweringBytes = []byte(a + b) }

//go:noinline
func benchmarkByteString(a []byte) { loweringString = string(a) }

//go:noinline
func benchmarkStringBytes(a string) { loweringBytes = []byte(a) }

//go:noinline
func benchmarkStringRunes(a string) { loweringRunes = []rune(a) }

//go:noinline
func benchmarkRuneString(a []rune) { loweringString = string(a) }

//go:noinline
func benchmarkGrow(a []byte) { loweringBytes = append(a, 1) }

//go:noinline
func benchmarkGrowBuffer(a []byte) {
	for i := 0; i < 2; i++ {
		a = append(a, 1)
	}
	loweringCapacity = cap(a)
	loweringBytes = a
}

// taintedBatch is the number of operations on a labelled input between 2 calls of reclaimDeadLabels. Each
// result has a label, and the runtime loses the label records that it frees when more than 1 024 wait for its
// worker: the next operations then run with no label. An operation frees 2 records at most.
const taintedBatch = 128

// reclaimDeadLabels makes the labelled results of the operations die, and makes the runtime take back the
// memory of their labels. The timer must be stopped.
func reclaimDeadLabels() {
	runtime.GC()
	// A record waits for 1 pass before the runtime can use its memory again.
	knobs.ReclaimRound()
	knobs.ReclaimRound()
}

func BenchmarkRuntimeLowerings(b *testing.B) {
	requireTracking(b)
	if knobs.Gate == nil || knobs.SetGate == nil || knobs.RetireTotals == nil || knobs.ReclaimRound == nil {
		b.Fatal("missing test control")
	}
	clean, tainted := new([64]byte), new([64]byte)
	cleanRunes, taintedRunes := new([64]rune), new([64]rune)
	for i := range clean {
		clean[i], tainted[i] = 'a', 'a'
		cleanRunes[i], taintedRunes[i] = 'a', 'a'
	}
	if !heapranges.Set(addr(tainted), 64, 1, heapranges.Immutable) || !heapranges.Set(addr(taintedRunes), 256, 1, heapranges.Immutable) {
		b.Fatal("could not taint benchmark inputs")
	}
	defer heapranges.Clear(addr(tainted), 64)
	defer heapranges.Clear(addr(taintedRunes), 256)
	original := knobs.Gate()
	defer knobs.SetGate(original)
	for _, mode := range []struct {
		name    string
		gate    uint32
		tainted bool
	}{{"off", 2, false}, {"armed", 0, false}, {"live_clean", 1, false}, {"live_tainted", 1, true}} {
		b.Run(mode.name, func(b *testing.B) {
			knobs.SetGate(mode.gate)
			data, runes := clean, cleanRunes
			if mode.tainted {
				data, runes = tainted, taintedRunes
			}
			s := unsafe.String(&data[0], len(data)) //nolint:gosec // The inputs remain live during each benchmark.
			stringResult := func() (unsafe.Pointer, uintptr) {
				return unsafe.Pointer(unsafe.StringData(loweringString)), uintptr(len(loweringString)) //nolint:gosec // The result stays live in its variable.
			}
			bytesResult := func() (unsafe.Pointer, uintptr) {
				return unsafe.Pointer(unsafe.SliceData(loweringBytes)), uintptr(len(loweringBytes)) //nolint:gosec // The result stays live in its variable.
			}
			runesResult := func() (unsafe.Pointer, uintptr) {
				return unsafe.Pointer(unsafe.SliceData(loweringRunes)), uintptr(len(loweringRunes)) * unsafe.Sizeof(rune(0)) //nolint:gosec // The result stays live in its variable.
			}
			operations := []struct {
				name string
				fn   func()
				// result gives the memory of the last result of fn.
				result func() (unsafe.Pointer, uintptr)
			}{
				{"concat", func() { benchmarkConcat(s, s) }, stringResult},
				{"concatbytes", func() { benchmarkConcatBytes(s, s) }, bytesResult},
				{"bytestostring", func() { benchmarkByteString(data[:]) }, stringResult},
				{"stringtobytes", func() { benchmarkStringBytes(s) }, bytesResult},
				{"stringtorunes", func() { benchmarkStringRunes(s) }, runesResult},
				{"runestostring", func() { benchmarkRuneString(runes[:]) }, stringResult},
				{"grow", func() { benchmarkGrow(data[:64:64]) }, bytesResult},
				{"growbuf", func() { benchmarkGrowBuffer(data[:2:2]) }, bytesResult},
			}
			for _, op := range operations {
				b.Run(op.name, func(b *testing.B) {
					b.ReportAllocs()
					if !mode.tainted {
						for b.Loop() {
							op.fn()
						}
						return
					}
					_, lost := knobs.RetireTotals()
					dropped := heapranges.DroppedWrites()
					for done := 1; b.Loop(); done++ {
						op.fn()
						if done%taintedBatch == 0 {
							b.StopTimer()
							reclaimDeadLabels()
							b.StartTimer()
						}
					}
					b.StopTimer()
					reclaimDeadLabels()
					if _, now := knobs.RetireTotals(); now != lost {
						b.Fatalf("the runtime lost %d label records: the operations ran with no label", now-lost)
					}
					// A write can be dropped with no lost record, for example when the runtime has no free
					// record for the label of a result.
					if now := heapranges.DroppedWrites(); now != dropped {
						b.Fatalf("the runtime dropped %d writes: the operations ran with no label", now-dropped)
					}
					if gate := knobs.Gate(); gate != mode.gate {
						b.Fatalf("the gate is %d at the end of the benchmark, want %d: taint tracking stopped", gate, mode.gate)
					}
					// Without this check, an operation with no propagation hook gives a fast result with the
					// name of a tainted operation.
					op.fn()
					if p, n := op.result(); !heapranges.Any(p, n) {
						b.Fatal("the result of the operation has no label")
					}
					reclaimDeadLabels()
				})
			}
		})
	}
	runtime.KeepAlive(clean)
	runtime.KeepAlive(tainted)
	runtime.KeepAlive(cleanRunes)
	runtime.KeepAlive(taintedRunes)
	runtime.KeepAlive(loweringCapacity)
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
