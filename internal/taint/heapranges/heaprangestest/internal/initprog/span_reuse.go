// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func checkFreedSpanStates[T any](spans map[uintptr]T) bool {
	checked := 0
	for id := range spans {
		freed, valid := knobs.FreedSpanState(id)
		if freed {
			checked++
			if !valid {
				return false
			}
		}
	}
	return checked != 0
}

func createTableSpans() (map[uintptr]uint64, string) {
	values := make([]*[256]byte, 0, 4096)
	spans := make(map[uintptr]uint64)
	for i := 0; i < cap(values); i++ {
		value := new([256]byte)
		values = append(values, value)
		p := addr(value)
		if !knobs.CompareEntry(p, 0, ^uint32(1)) {
			return nil, "could not mark small object"
		}
		id, table := knobs.SpanIdentity(p), knobs.SpanState(p)
		if id == 0 || table == 0 || table&63 != 0 {
			return nil, "small object did not use a table"
		}
		spans[id] = table
	}
	runtime.KeepAlive(values)
	return spans, ""
}

func findTableOnLargeSpan(spans map[uintptr]uint64) (map[uintptr]uint64, string) {
	values := make([]*[32768]byte, 0, 8192)
	matches := make(map[uintptr]uint64)
	for i := 0; i < cap(values); i++ {
		value := new([32768]byte)
		values = append(values, value)
		p := addr(value)
		id := knobs.SpanIdentity(p)
		table, exists := spans[id]
		if !exists {
			continue
		}
		if knobs.SpanElements(p) != 1 || knobs.SpanState(p) != table || knobs.ReadEntry(p) != 0 {
			return nil, "reused large span had a stale entry, multiple elements or lost its table"
		}
		before := knobs.TablesCreated()
		if !knobs.CompareEntry(p, 0, ^uint32(1)) || knobs.SpanState(p) != table || knobs.ReadEntry(p) != ^uint32(1) || knobs.TablesCreated() != before {
			return nil, "large span did not reuse its table"
		}
		matches[id] = table
		if len(matches) >= 32 {
			break
		}
	}
	runtime.KeepAlive(values)
	if len(matches) < 32 {
		return nil, fmt.Sprintf("too few small-to-large spans: candidates=%d allocations=%d", len(matches), len(values))
	}
	return matches, ""
}

func findTableOnSmallSpan(spans map[uintptr]uint64) string {
	values := make([]*[256]byte, 0, 65536)
	for i := 0; i < cap(values); i++ {
		value := new([256]byte)
		values = append(values, value)
		p := addr(value)
		table, exists := spans[knobs.SpanIdentity(p)]
		if !exists {
			continue
		}
		if knobs.SpanElements(p) <= 1 || knobs.SpanState(p) != table || knobs.ReadEntry(p) != 0 {
			return "reused small span had a stale entry, one element or lost its table"
		}
		before := knobs.TablesCreated()
		if !knobs.CompareEntry(p, 0, ^uint32(1)) || knobs.SpanState(p) != table || knobs.TablesCreated() != before {
			return "small span did not reuse its table"
		}
		runtime.KeepAlive(values)
		return ""
	}
	runtime.KeepAlive(values)
	return fmt.Sprintf("no large span struct was reused for a small object: candidates=%d allocations=%d", len(spans), len(values))
}

func createInlineSpans() (map[uintptr]bool, string) {
	values := make([]*[65536]byte, 0, 512)
	spans := make(map[uintptr]bool)
	for i := 0; i < cap(values); i++ {
		value := new([65536]byte)
		values = append(values, value)
		p := addr(value)
		id := knobs.SpanIdentity(p)
		if id == 0 || !knobs.CompareEntry(p, 0, ^uint32(1)) || knobs.SpanState(p)&63 != 2 {
			return nil, "large object did not use an inline entry"
		}
		spans[id] = true
	}
	runtime.KeepAlive(values)
	return spans, ""
}

func findInlineOnSmallSpan(spans map[uintptr]bool) string {
	values := make([]*[256]byte, 0, 65536)
	for i := 0; i < cap(values); i++ {
		value := new([256]byte)
		values = append(values, value)
		p := addr(value)
		if !spans[knobs.SpanIdentity(p)] {
			continue
		}
		if knobs.SpanElements(p) <= 1 || knobs.SpanState(p) != 0 || knobs.ReadEntry(p) != 0 {
			return "reused small span retained an inline entry or had one element"
		}
		before := knobs.TablesCreated()
		if !knobs.CompareEntry(p, 0, ^uint32(1)) || knobs.SpanState(p) == 0 || knobs.SpanState(p)&63 != 0 || knobs.TablesCreated() != before+1 {
			return "reused small span did not allocate a table"
		}
		runtime.KeepAlive(values)
		return ""
	}
	runtime.KeepAlive(values)
	return "no inline span struct was reused for a small object"
}

func exerciseInlineSpanReuse() string {
	spans, err := createInlineSpans()
	if err != "" {
		return err
	}
	for attempt := 0; attempt < 8; attempt++ {
		runtime.GC()
		if attempt == 0 {
			runtime.GC()
			if !checkFreedSpanStates(spans) {
				return "freed inline spans were not zero or no freed span was observed"
			}
		}
		err = findInlineOnSmallSpan(spans)
		if err == "" {
			break
		}
		if err != "no inline span struct was reused for a small object" {
			return err
		}
	}
	if err != "" {
		return err
	}
	if !reservedQueuesClean() {
		return "reserved entry was queued"
	}
	return ""
}

func exerciseTableSpanReuse() string {
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	spans, err := createTableSpans()
	if err != "" {
		return err
	}
	runtime.GC()
	runtime.GC()
	if !checkFreedSpanStates(spans) {
		return "freed table spans were not detached or no freed span was observed"
	}
	var reused map[uintptr]uint64
	for attempt := 0; attempt < 8; attempt++ {
		reused, err = findTableOnLargeSpan(spans)
		if err == "" {
			break
		}
		if !strings.HasPrefix(err, "too few small-to-large spans:") {
			return err
		}
		runtime.GC()
	}
	if err != "" {
		return err
	}
	for attempt := 0; attempt < 8; attempt++ {
		runtime.GC()
		if attempt == 0 {
			runtime.GC()
			if !checkFreedSpanStates(reused) {
				return "freed reused spans were not detached or no freed span was observed"
			}
		}
		err = findTableOnSmallSpan(reused)
		if err == "" {
			break
		}
		if !strings.HasPrefix(err, "no large span struct was reused for a small object:") {
			return err
		}
	}
	if err != "" {
		return err
	}
	if !reservedQueuesClean() {
		return "reserved entry was queued"
	}
	return ""
}
