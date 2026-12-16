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

func reservedQueuesClean() bool {
	for processor := uint32(0); processor < 2; processor++ {
		_, _, _, producer, _ := knobs.Retirement(processor, 0)
		for pos := uint32(0); pos < producer; pos++ {
			entry, _, _, _, _ := knobs.Retirement(processor, pos)
			if entry == ^uint32(0) || entry == ^uint32(1) {
				return false
			}
		}
	}
	return true
}

func exerciseReserved(mode string) string {
	debug.SetGCPercent(-1)
	debug.SetMemoryLimit(math.MaxInt64)
	if _, _, ok := knobs.InitSlabWorker(1 << 20); !ok {
		return "worker initialization failed"
	}
	knobs.SetGate(1)
	defer knobs.SetGate(0)
	if mode == "death-private" || mode == "death-poison" {
		return exerciseReservedDeath(mode == "death-poison")
	}
	if mode == "freegc-private" || mode == "freegc-poison" {
		return exerciseReservedFreegc(mode == "freegc-poison")
	}
	if mode == "table-span-reuse" {
		return exerciseTableSpanReuse()
	}
	if mode == "inline-span-reuse" {
		return exerciseInlineSpanReuse()
	}
	if mode == "death-span" {
		return exerciseSpanPoisonDeath()
	}
	if mode == "inline" {
		return exerciseReservedInline()
	}
	if mode == "private" || mode == "poison" {
		value := new([65536]byte)
		p := addr(&value[0])
		defer runtime.KeepAlive(value)
		if mode == "private" {
			if !knobs.CompareEntry(p, 0, ^uint32(1)) || heapranges.Any(p, 1) {
				return "private entry is not clean"
			}
			if !heapranges.Set(p, 1, 1, heapranges.Private) {
				return "could not label private object"
			}
			heapranges.Clear(p, 1)
			knobs.RefillOnce()
			runtime.GC()
			if knobs.ReadEntry(p) != ^uint32(1) || heapranges.Any(p, 1) {
				return "private entry was not retained"
			}
		} else {
			if _, _, ok := knobs.PoisonEntry(p); !ok || knobs.ReadEntry(p) != ^uint32(0) || !heapranges.Any(p, 1) {
				return "poison entry is not conservative"
			}
			heapranges.Clear(p, 1)
			if knobs.ReadEntry(p) != ^uint32(0) {
				return "clear removed poison"
			}
		}
		if !reservedQueuesClean() {
			return "reserved entry was queued"
		}
		return ""
	}
	return exerciseExhaustedSpan(mode)
}

func exerciseReservedFreegc(poison bool) string {
	if knobs.FreegcEnabled == nil || !knobs.FreegcEnabled() {
		return "runtime freegc is unavailable"
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	value := new([64]byte)
	p := addr(value)
	address := uintptr(p)
	if !knobs.CompareEntry(p, 0, ^uint32(1)) {
		return "could not mark private object"
	}
	if poison {
		if _, _, ok := knobs.PoisonEntry(p); !ok {
			return "could not poison object"
		}
	}
	if !knobs.Freegc(p, 64) {
		return "freegc refused object"
	}
	replacement := new([64]byte)
	rp := addr(replacement)
	if uintptr(rp) != address || knobs.ReadEntry(rp) != 0 || !reservedQueuesClean() {
		return "freegc did not clear reserved entry before reuse"
	}
	runtime.KeepAlive(replacement)
	return ""
}

// reuseRounds is the largest number of allocation rounds of a reuse scenario.
// The allocator does not promise that the first round gets the freed
// addresses: a scenario allocates until it has enough of them.
const reuseRounds = 16

func prepareReservedDeath(poison bool) (map[uintptr]bool, []*[256]byte, string) {
	dead := make(map[uintptr]bool)
	live := make([]*[256]byte, 0, 256)
	for i := 0; i < 1024; i++ {
		value := new([256]byte)
		p := addr(value)
		if !knobs.CompareEntry(p, 0, ^uint32(1)) {
			return nil, nil, "could not mark private object"
		}
		if poison {
			if _, _, ok := knobs.PoisonEntry(p); !ok {
				return nil, nil, "could not poison object"
			}
		}
		if i%4 == 0 {
			live = append(live, value)
		} else {
			dead[uintptr(p)] = true
		}
	}
	return dead, live, ""
}

func exerciseReservedDeath(poison bool) string {
	dead, live, err := prepareReservedDeath(poison)
	if err != "" {
		return err
	}
	runtime.GC()
	reused := 0
	values := make([]*[256]byte, 0, reuseRounds*4096)
	for round := 0; round < reuseRounds && reused < 64; round++ {
		for i := 0; i < 4096; i++ {
			value := new([256]byte)
			values = append(values, value)
			p := addr(value)
			if dead[uintptr(p)] {
				reused++
				if got := knobs.ReadEntry(p); got != 0 {
					return fmt.Sprintf("dead reserved entry survived reuse: %x", got)
				}
			}
		}
	}
	want := ^uint32(1)
	if poison {
		want = ^uint32(0)
	}
	for _, value := range live {
		if knobs.ReadEntry(addr(value)) != want {
			return "live reserved entry was cleared"
		}
	}
	runtime.KeepAlive(values)
	runtime.KeepAlive(live)
	if reused < 64 {
		return fmt.Sprintf("reserved reuse=%d after %d rounds", reused, reuseRounds)
	}
	if !reservedQueuesClean() {
		return "reserved entry queued"
	}
	return ""
}

func prepareSpanPoisonDeath() (map[uintptr]bool, *[256]byte, string) {
	dead := make(map[uintptr]bool)
	var live *[256]byte
	for i := 0; i < 4096; i++ {
		value := new([256]byte)
		p := addr(value)
		if _, _, ok := knobs.PoisonEntry(p); !ok || knobs.SpanState(p) != 1 {
			return nil, nil, "could not poison span"
		}
		if i == 0 {
			live = value
		} else {
			dead[uintptr(p)] = true
		}
	}
	return dead, live, ""
}

func exerciseSpanPoisonDeath() string {
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	dead, live, err := prepareSpanPoisonDeath()
	if err != "" {
		return err
	}
	runtime.GC()
	if knobs.SpanState(addr(live)) != 1 || knobs.ReadEntry(addr(live)) != ^uint32(0) {
		return "live span poison was cleared"
	}
	values := make([]*[256]byte, 0, reuseRounds*8192)
	reused, cleared := 0, 0
	for round := 0; round < reuseRounds && cleared < 64; round++ {
		for i := 0; i < 8192; i++ {
			value := new([256]byte)
			values = append(values, value)
			p := addr(value)
			if dead[uintptr(p)] {
				reused++
				if knobs.ReadEntry(p) == 0 {
					cleared++
				}
			}
		}
	}
	runtime.KeepAlive(values)
	runtime.KeepAlive(live)
	if cleared < 64 {
		return fmt.Sprintf("span poison cleared on %d of %d reused slots after %d rounds", cleared, reused, reuseRounds)
	}
	if !reservedQueuesClean() {
		return "reserved entry queued"
	}
	return ""
}

func exerciseReservedInline() string {
	value, clean := new([65536]byte), new([65536]byte)
	p, q := addr(value), addr(clean)
	defer runtime.KeepAlive(value)
	defer runtime.KeepAlive(clean)
	if !heapranges.Set(p, 1, 1, heapranges.Immutable) || knobs.SpanState(p)&63 != 2 {
		return "large object did not use inline entry"
	}
	heapranges.Clear(p, 1)
	if knobs.SpanState(p) != 0 {
		return "clear did not reset inline field"
	}
	if !heapranges.Set(p, 1, 1, heapranges.Immutable) || !heapranges.Copy(p, q, 1, heapranges.Immutable, heapranges.NoOwner) || knobs.SpanState(p) != 0 {
		return "clean copy did not reset inline field"
	}
	if !reservedQueuesClean() {
		return "reserved entry was queued"
	}
	return ""
}

func reservedSpanCandidates() (*[256]byte, *[256]byte, uintptr) {
	spans := make(map[uintptr][]*[256]byte)
	for i := 0; i < 4096; i++ {
		value := new([256]byte)
		p := addr(value)
		offset, size, index, ok := knobs.Classify(p, 1)
		if !ok {
			return nil, nil, 0
		}
		base := uintptr(p) - offset - uintptr(index)*size
		spans[base] = append(spans[base], value)
		if len(spans[base]) == 8 {
			return spans[base][0], spans[base][1], base
		}
	}
	return nil, nil, 0
}

func exerciseExhaustedSpan(mode string) string {
	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)
	first, second, span := reservedSpanCandidates()
	if first == nil {
		return "no destination span had enough objects"
	}
	runtime.GC()
	source := new([65536]byte)
	unused := new([512]byte)
	sp, dp := addr(source), addr(first)
	if knobs.SpanState(dp) != 0 {
		return "destination span already has a table"
	}
	switch mode {
	case "ordinary":
		if !heapranges.Set(sp, 1, 1, heapranges.Immutable) {
			return "could not label source"
		}
	case "sensitive":
		if !heapranges.Set(sp, 1, heapranges.Origin(1<<54), heapranges.Immutable) {
			return "could not label sensitive source"
		}
	case "unknown":
		if _, _, ok := knobs.PoisonEntry(sp); !ok {
			return "could not poison source"
		}
	default:
		return "unknown mode"
	}
	for knobs.AllocateUnits(1) != 0 {
	}
	if heapranges.Copy(dp, sp, 1, heapranges.Immutable, heapranges.NoOwner) || knobs.SpanState(dp) != 1 ||
		knobs.ReadEntry(addr(second)) != ^uint32(0) || !heapranges.Any(addr(second), 1) {
		return fmt.Sprintf("exhausted span not poisoned: state=%d", knobs.SpanState(dp))
	}
	if heapranges.Set(addr(unused), 1, 1, heapranges.Immutable) || knobs.SpanState(addr(unused)) != 0 {
		return "failed source label did not remain clean"
	}
	if heapranges.Copy(dp, sp, 1, heapranges.Private, heapranges.NoOwner) || knobs.ReadEntry(dp) != ^uint32(0) || !reservedQueuesClean() {
		return "poisoned span accepted a private buffer or queued a marker"
	}
	extras := make([]*[256]byte, 0, 8192)
	found := false
	for i := 0; i < cap(extras); i++ {
		value := new([256]byte)
		extras = append(extras, value)
		p := addr(value)
		offset, size, index, ok := knobs.Classify(p, 1)
		if ok && uintptr(p)-offset-uintptr(index)*size == span {
			found = true
			if knobs.ReadEntry(p) != ^uint32(0) || heapranges.Set(p, 1, 1, heapranges.Private) {
				return "new buffer in poisoned span became private"
			}
			break
		}
	}
	if !found {
		return "no new buffer was allocated in the poisoned span"
	}
	runtime.GC()
	if knobs.SpanState(dp) != 1 {
		return "sweep cleared a span with live objects"
	}
	runtime.KeepAlive(first)
	runtime.KeepAlive(second)
	runtime.KeepAlive(source)
	runtime.KeepAlive(unused)
	runtime.KeepAlive(extras)
	return ""
}
