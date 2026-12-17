// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bufio"
	"bytes"
	"strings"
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
)

// readerCalls returns functions that each make 1 call of a hooked reader function, on clean or on tainted
// bytes. The inner reader of each bufio.Reader has no hook, so it adds no call.
func readerCalls(t *testing.T, f fixture, tainted bool) map[string]func() {
	t.Helper()
	content, source := text(64), func() *scripted {
		return &scripted{data: text(64), repeat: read{size: -1, clean: true}}
	}
	if tainted {
		content = []byte(strings.Repeat(f.value, 6)[:64])
		source = func() *scripted { return &scripted{data: text(64), label: f.b, repeat: read{size: -1}} }
	}
	kept = append(kept, content)
	p := make([]byte, 64)
	kept = append(kept, p)
	check := func(n int, err error) {
		if n == 0 || err != nil {
			t.Errorf("a reader gave %d bytes: %v", n, err)
		}
	}
	fromBytes, fromString := bytes.NewReader(content), strings.NewReader(string(content))
	small, direct := bufio.NewReaderSize(source(), 16), bufio.NewReaderSize(source(), 16)
	return map[string]func(){
		"bytes.Reader.Read":      func() { check(fromBytes.Read(p[:8])) },
		"bytes.Reader.ReadAt":    func() { check(fromBytes.ReadAt(p[:8], 4)) },
		"strings.Reader.Read":    func() { check(fromString.Read(p[:8])) },
		"strings.Reader.ReadAt":  func() { check(fromString.ReadAt(p[:8], 4)) },
		"bufio.Reader.Read":      func() { check(small.Read(p[:4])) },
		"bufio.Reader.Read into": func() { check(direct.Read(p[:32])) },
	}
}

// TestReaderTelemetry checks that the count of the executed propagations has 1 for each call of a hooked reader
// function in a request that is analyzed, with clean bytes and with tainted bytes, and 0 in other cases.
func TestReaderTelemetry(t *testing.T) {
	count := func(call func()) uint64 {
		before := telemetry.ExecutedPropagation.Load()
		call()
		return telemetry.ExecutedPropagation.Load() - before
	}
	if !runChild(t) {
		// Taint tracking is off in this process.
		for name, call := range readerCalls(t, fixture{}, false) {
			if got := count(call); got != 0 {
				t.Errorf("taint tracking off: %s counts %d", name, got)
			}
		}
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer finish()
	for _, tainted := range []bool{false, true} {
		for name, call := range readerCalls(t, f, tainted) {
			if got := count(call); got != 1 {
				t.Errorf("tainted bytes: %v: %s counts %d, want 1", tainted, name, got)
			}
		}
		done := make(chan uint64)
		go func() {
			total := uint64(0)
			for _, call := range readerCalls(t, f, tainted) {
				total += count(call)
			}
			done <- total
		}()
		if got := <-done; got != 0 {
			t.Errorf("tainted bytes: %v: a goroutine with no request counts %d", tainted, got)
		}
	}
	// ReadBytes on an empty buffer calls fill 1 time: these are 2 calls of hooked functions.
	lines := bufio.NewReaderSize(&unhooked{data: []byte("a line\nand more")}, 64)
	if got := count(func() { _, _ = lines.ReadBytes('\n') }); got != 2 {
		t.Errorf("ReadBytes with 1 fill counts %d, want 2", got)
	}
	// The next line is in the buffer: no fill.
	if got := count(func() { _, _ = lines.ReadBytes('e') }); got != 1 {
		t.Errorf("ReadBytes with no fill counts %d, want 1", got)
	}
}
