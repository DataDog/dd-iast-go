// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bufio"
	"fmt"
	"strings"
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// readerScenario reads a text through a bufio.Reader, with a read that fills the buffer, a fill that moves unread
// bytes, a copy of buffered bytes, and a result that is longer than the buffer. It returns the results, and
// the number of bytes of each read of the inner reader.
func readerScenario(label heapranges.Origin) string {
	source := &scripted{data: text(40), label: label, reads: []read{{size: 10}}, repeat: read{size: -1}}
	reader := bufio.NewReaderSize(source, 16)
	p := make([]byte, 32)
	kept = append(kept, p)
	first, _ := reader.Read(p[:3])
	peeked, _ := reader.Peek(9)
	text := fmt.Sprintf("%q %q", p[:first], peeked)
	second, _ := reader.Read(p[:5])
	line, err := reader.ReadBytes('z')
	return fmt.Sprintf("%s %q %q %v %v", text, p[:second], line, err, source.sizes)
}

// TestCircuitBreaker runs fmt and a bufio.Reader in each state of the gate, in 1 process for each. A failure of
// the range work of a wrapper stops taint tracking for the process, and the wrapped functions give the results
// and make the calls of a build with no instrumentation.
func TestCircuitBreaker(t *testing.T) {
	const (
		armed, tripped = 0, 3
		stopped        = "heap taint tracking stopped: "
	)
	for _, mode := range []struct {
		name string
		// failAt is the call of the range work that fails: the first call is before the callback of the
		// Formatter, and the fifth call is after it.
		failAt int64
		// readerFailAt is the call of the range work of the reader wrappers that fails: the first call is the copy
		// of the first read, the second one is in the fill wrapper before the read of the inner reader, and the
		// third one is after that read.
		readerFailAt int64
	}{
		{name: "armed"},
		{name: "live, failure before the callback", failAt: 1},
		{name: "live, failure after the callback", failAt: 5},
		{name: "live, failure in the Read wrapper", readerFailAt: 1},
		{name: "live, failure in the fill wrapper before the inner read", readerFailAt: 2},
		{name: "live, failure in the fill wrapper after the inner read", readerFailAt: 3},
		{name: "tripped"},
	} {
		t.Run(mode.name, func(t *testing.T) {
			if !runChild(t) {
				// Each process trips 1 time. The trip writes its log with fmt, whose hooks are still in place:
				// it must not start again.
				if count := strings.Count(childOutput, stopped); count != 1 {
					t.Fatalf("the child logged %d trips:\n%s", count, childOutput)
				}
				return
			}
			mock := mocktracer.Start()
			defer mock.Stop()
			f, finish := newFixture(t)
			defer finish()
			format := func() (string, string, int) {
				methodCalls = 0
				text := fmt.Sprintf("%s|%v|%x|%q", f.value, writer{text: f.last}, f.value, f.first)
				panicked := fmt.Sprintf("%s|%v|%s", f.first, writer{text: f.last, panic: true}, f.last)
				return text, panicked, methodCalls
			}
			check := func(when string, state uint32) {
				t.Helper()
				text, panicked, calls := format()
				// These are the values of a build with no instrumentation.
				if text != "a\"é\n\x00😀z|v:😀z|6122c3a90a00f09f98807a|\"a\\\"é\"" || panicked != "a\"é|%!v(PANIC=Format method: the callback panics)|😀z" || calls != 2 {
					t.Fatalf("%s: text %q, text with a panic %q, %d calls", when, text, panicked, calls)
				}
				if got := readerScenario(f.b); got != `"abc" "defghijkl" "defgh" "ijklmnopqrstuvwxyz" <nil> [10 9 5 16]` {
					t.Fatalf("%s: the reader gave %s", when, got)
				}
				if testcontrol.Gate() != state {
					t.Fatalf("%s: the gate is %d, want %d", when, testcontrol.Gate(), state)
				}
			}
			trips := telemetry.HeapTaintTrips.Load()
			switch mode.name {
			case "armed":
				testcontrol.SetGate(armed)
				knobs.FailFmtAnalysis(1)
				knobs.FailReaderAnalysis(1)
				check("armed", armed)
				if knobs.PendingFmtFailure() != 1 || knobs.PendingReaderFailure() != 1 {
					t.Fatal("a wrapper did range work while the gate was armed")
				}
			case "tripped":
				heapranges.Trip("test")
				knobs.FailFmtAnalysis(1)
				knobs.FailReaderAnalysis(1)
				check("tripped", tripped)
				if knobs.PendingFmtFailure() != 1 || knobs.PendingReaderFailure() != 1 {
					t.Fatal("a wrapper did range work after the trip")
				}
			default:
				if got := f.mask(sprintf("%s", f.last)); got != "BBBBB" {
					t.Fatalf("the wrappers do not work before the failure: mask %s", got)
				}
				p := make([]byte, 32)
				kept = append(kept, p)
				if n, _ := bufio.NewReaderSize(&scripted{data: text(8), label: f.b, repeat: read{size: -1}}, 16).Read(p[:8]); n != 8 || f.mask(bytesText(p[:8])) != repeat("B", 8) {
					t.Fatalf("the reader wrappers do not work before the failure: mask %s", f.mask(bytesText(p[:8])))
				}
				knobs.FailFmtAnalysis(mode.failAt)
				knobs.FailReaderAnalysis(mode.readerFailAt)
				check("failure", tripped)
				if knobs.PendingFmtFailure() != 0 || knobs.PendingReaderFailure() != 0 || telemetry.HeapTaintTrips.Load() != trips+1 {
					t.Fatalf("%d and %d calls before the failure, %d trips", knobs.PendingFmtFailure(), knobs.PendingReaderFailure(), telemetry.HeapTaintTrips.Load()-trips)
				}
			}
			// The gate never goes back to live: a later call does no range work and gives no range.
			knobs.FailFmtAnalysis(1)
			knobs.FailReaderAnalysis(1)
			for range 3 {
				heapranges.Trip("again")
				check("after", tripped)
			}
			if knobs.PendingReaderFailure() != 1 {
				t.Fatal("a reader wrapper did range work after the trip")
			}
			if got := sprintf("%s", f.last); knobs.PendingFmtFailure() != 1 || len(stringRanges(got)) != 0 || heapranges.Enabled() {
				t.Fatalf("after the trip: %d calls before the failure, ranges %+v, enabled %v", knobs.PendingFmtFailure(), stringRanges(got), heapranges.Enabled())
			}
			if _, _, calls := format(); calls != 2 || telemetry.HeapTaintTrips.Load()-trips != 1 {
				t.Fatalf("after the trip: %d calls, %d trips", calls, telemetry.HeapTaintTrips.Load()-trips)
			}
		})
	}
}
