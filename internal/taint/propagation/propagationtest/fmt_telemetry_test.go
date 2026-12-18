// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/heartbeat"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

var hookedFunctions = knobs.FmtHookPoints + knobs.StringsHookPoints + knobs.BytesHookPoints + knobs.StrconvHookPoints + knobs.URLHookPoints +
	knobs.ReaderHookPoints + knobs.JSONHookPoints + knobs.ReadAllHookPoints + testcontrol.LoweringHookPoints()

var errFormatted = errors.New("failed")

// formatRounds calls 4 fmt functions in each round, and returns the number of hooked calls: the quoted verb of
// the last function also calls strconv.AppendQuote.
func formatRounds(rounds int, value string) uint64 {
	for range rounds {
		methodCalls += len(fmt.Sprintf("id=%s", value))
		methodCalls += len(fmt.Sprint(value, 7))
		methodCalls += len(fmt.Errorf("%s: %w", value, errFormatted).Error())
		written, _ := fmt.Fprintf(io.Discard, "%q|%x", value, value)
		methodCalls += written
	}
	return uint64(5 * rounds) //nolint:gosec // The number of rounds is small.
}

// TestFmtTelemetry checks the 2 propagation counts of the telemetry: the number of hooked functions of the
// build, and the number of hooked calls in the requests that are analyzed.
func TestFmtTelemetry(t *testing.T) {
	if !runChild(t) {
		// Taint tracking is off in this process: the build still has its hooks, and no call is counted.
		mock := mocktracer.Start()
		defer mock.Stop()
		executed := telemetry.ExecutedPropagation.Load()
		formatRounds(5, "value")
		if got := telemetry.ExecutedPropagation.Load() - executed; got != 0 || telemetry.InstrumentedPropagation.Load() != hookedFunctions {
			t.Fatalf("taint tracking off: %d calls counted, %d hooked functions", got, telemetry.InstrumentedPropagation.Load())
		}
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer finish()
	if got := telemetry.InstrumentedPropagation.Load(); got != hookedFunctions {
		t.Fatalf("%d hooked functions, want %d", got, hookedFunctions)
	}

	executed := telemetry.ExecutedPropagation.Load()
	done := make(chan uint64)
	go func() { done <- formatRounds(5, f.value) }()
	<-done
	if got := telemetry.ExecutedPropagation.Load() - executed; got != 0 {
		t.Fatalf("a goroutine with no request: %d calls counted", got)
	}
	calls := formatRounds(5, f.value) + formatRounds(3, "clean")
	if got := telemetry.ExecutedPropagation.Load() - executed; got != calls {
		t.Fatalf("in a request: %d calls counted, want %d", got, calls)
	}

	previous := config.TelemetryVerbosity
	config.TelemetryVerbosity = config.LogLevelDebug
	defer func() { config.TelemetryVerbosity = previous }()
	telemetry.ExecutedPropagation.Store(calls)
	type submission struct {
		name  string
		value float64
	}
	var sent []submission
	count := func(name string, _ []string, value float64) { sent = append(sent, submission{name, value}) }
	heartbeat.Report(heartbeat.Metrics{Count: count, Gauge: count})
	for _, want := range []submission{{"instrumented.propagation", float64(hookedFunctions)}, {"executed.propagation", float64(calls)}} {
		if !slices.Contains(sent, want) {
			t.Errorf("the heartbeat did not send %+v: %+v", want, sent)
		}
	}
}
