// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heartbeat_test

import (
	"sync/atomic"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/heartbeat"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/stretchr/testify/assert"
)

type submission struct {
	name  string
	tags  []string
	value float64
}

func record(out *[]submission) heartbeat.Metrics {
	count := func(name string, tags []string, value float64) {
		*out = append(*out, submission{name, tags, value})
	}
	return heartbeat.Metrics{Count: count, Gauge: count}
}

// setCounters sets the test values of the telemetry counters, and restores the
// previous values when the test ends.
func setCounters(t *testing.T) {
	t.Helper()

	var sources [len(telemetry.InstrumentedSource)]uint64
	for i := range telemetry.InstrumentedSource {
		sources[i] = telemetry.InstrumentedSource[i].Swap(0)
	}
	var sinks [len(telemetry.InstrumentedSink)]uint64
	for i := range telemetry.InstrumentedSink {
		sinks[i] = telemetry.InstrumentedSink[i].Swap(0)
	}
	propagation := telemetry.InstrumentedPropagation.Swap(0)
	tainted := telemetry.RequestTainted.Swap(0)
	executedPropagation := telemetry.ExecutedPropagation.Swap(0)
	// All the executed source and sink counters are saved and set to zero, so
	// that only the counters set below are submitted.
	executed := map[*atomic.Uint64]uint64{}
	for _, counter := range telemetry.ExecutedSource.Each {
		executed[counter] = counter.Swap(0)
	}
	for _, counter := range telemetry.ExecutedSink.Each {
		executed[counter] = counter.Swap(0)
	}
	verbosity := config.TelemetryVerbosity
	t.Cleanup(func() {
		for i, cnt := range sources {
			telemetry.InstrumentedSource[i].Store(cnt)
		}
		for i, cnt := range sinks {
			telemetry.InstrumentedSink[i].Store(cnt)
		}
		telemetry.InstrumentedPropagation.Store(propagation)
		telemetry.RequestTainted.Store(tainted)
		telemetry.ExecutedPropagation.Store(executedPropagation)
		for counter, cnt := range executed {
			counter.Store(cnt)
		}
		config.TelemetryVerbosity = verbosity
	})

	telemetry.InstrumentedSource[constants.OriginHttpRequestQuery].Store(3)
	telemetry.InstrumentedPropagation.Store(4)
	telemetry.InstrumentedSink[constants.VulnerabilityTypeWeakHash].Store(5)
	telemetry.InstrumentedSink[constants.VulnerabilityTypeWeakCipher].Store(8)
	telemetry.RequestTainted.Store(6)
	telemetry.ExecutedPropagation.Store(7)
	telemetry.ExecutedSource.HttpRequestQuery.Store(9)
	telemetry.ExecutedSink.WeakHash.Store(10)
}

// buildTime are the submissions of the build-time metrics set by setCounters.
var buildTime = []submission{
	{"instrumented.source", []string{"source_type:http.request.query"}, 3},
	{"instrumented.propagation", nil, 4},
	{"instrumented.sink", []string{"vulnerability_type:WEAK_CIPHER"}, 8},
	{"instrumented.sink", []string{"vulnerability_type:WEAK_HASH"}, 5},
}

// runTime are the submissions of the run-time metrics set by setCounters
// (without "executed.tainted" and "executed.propagation", which need the DEBUG verbosity).
var runTime = []submission{
	{"request.tainted", nil, 6},
	{"executed.source", []string{"source_type:http.request.query"}, 9},
	{"executed.sink", []string{"vulnerability_type:WEAK_HASH"}, 10},
}

func TestReportOff(t *testing.T) {
	setCounters(t)
	config.TelemetryVerbosity = config.LogLevelOff

	var got []submission
	heartbeat.Report(record(&got))

	assert.Empty(t, got)
	// The run-time counters are not reset.
	assert.Equal(t, uint64(6), telemetry.RequestTainted.Load())
}

func TestReportMandatory(t *testing.T) {
	setCounters(t)
	config.TelemetryVerbosity = config.LogLevelMandatory

	var got []submission
	heartbeat.Report(record(&got))

	for _, s := range got {
		assert.NotContains(t, []string{"request.tainted", "executed.tainted"}, s.name)
	}
	assert.Equal(t, uint64(6), telemetry.RequestTainted.Load())
}

func TestReportInformation(t *testing.T) {
	setCounters(t)
	config.TelemetryVerbosity = config.LogLevelInformation

	var got []submission
	heartbeat.Report(record(&got))
	assert.Equal(t, append(append([]submission(nil), buildTime...), runTime...), got)

	// The run-time counters are reset, except "executed.propagation", which is
	// only submitted with the DEBUG verbosity. The build-time counters are not.
	assert.Zero(t, telemetry.RequestTainted.Load())
	assert.Zero(t, telemetry.ExecutedSource.HttpRequestQuery.Load())
	assert.Zero(t, telemetry.ExecutedSink.WeakHash.Load())
	assert.Equal(t, uint64(7), telemetry.ExecutedPropagation.Load())

	// The next heartbeat submits the build-time metrics again, and no run-time
	// metric (they are zero).
	got = nil
	heartbeat.Report(record(&got))
	assert.Equal(t, buildTime, got)
}

func TestReportDebug(t *testing.T) {
	setCounters(t)
	config.TelemetryVerbosity = config.LogLevelDebug

	var got []submission
	heartbeat.Report(record(&got))
	want := append(append([]submission(nil), buildTime...), runTime...)
	want = append(want, submission{"executed.tainted", nil, 6}, submission{"executed.propagation", nil, 7})
	assert.Equal(t, want, got)
	assert.Zero(t, telemetry.ExecutedPropagation.Load())
	assert.Zero(t, telemetry.RequestTainted.Load())
}

func TestReportDebugReadsTaintedCountOnce(t *testing.T) {
	setCounters(t)
	config.TelemetryVerbosity = config.LogLevelDebug

	// A request ends while the heartbeat runs, after the read of the counter.
	var got []submission
	metrics := record(&got)
	count := metrics.Count
	metrics.Count = func(name string, tags []string, value float64) {
		if name == "request.tainted" {
			telemetry.RequestTainted.Add(4)
		}
		count(name, tags, value)
	}
	heartbeat.Report(metrics)
	assert.Contains(t, got, submission{"request.tainted", nil, 6})
	assert.Contains(t, got, submission{"executed.tainted", nil, 6})

	got = nil
	heartbeat.Report(record(&got))
	assert.Contains(t, got, submission{"request.tainted", nil, 4})
	assert.Contains(t, got, submission{"executed.tainted", nil, 4})
}

func TestReportDebugSendsNoZeroTaintedCount(t *testing.T) {
	setCounters(t)
	telemetry.RequestTainted.Store(0)
	config.TelemetryVerbosity = config.LogLevelDebug

	var got []submission
	heartbeat.Report(record(&got))

	for _, s := range got {
		assert.NotContains(t, []string{"request.tainted", "executed.tainted"}, s.name)
	}
}

func TestReportExecutedLowerings(t *testing.T) {
	executedPropagation := func(got []submission) []submission {
		var sent []submission
		for _, s := range got {
			if s.name == "executed.propagation" {
				sent = append(sent, s)
			}
		}
		return sent
	}
	setCounters(t)
	var lowerings uint64
	heartbeat.SetExecutedLowerings(t, func() uint64 { return lowerings })

	config.TelemetryVerbosity = config.LogLevelInformation
	lowerings = 2
	var got []submission
	heartbeat.Report(record(&got))
	assert.Empty(t, executedPropagation(got), "verbosity INFORMATION")

	// The 7 executions of the other hooks, and the runtime count.
	config.TelemetryVerbosity = config.LogLevelDebug
	lowerings = 5
	got = nil
	heartbeat.Report(record(&got))
	assert.Equal(t, []submission{{"executed.propagation", nil, 12}}, executedPropagation(got), "heartbeat 1")

	// A heartbeat with a lower verbosity reports nothing, and loses nothing.
	config.TelemetryVerbosity = config.LogLevelInformation
	lowerings = 7
	got = nil
	heartbeat.Report(record(&got))
	assert.Empty(t, executedPropagation(got), "heartbeat 2, verbosity INFORMATION")

	// The runtime count never resets: the heartbeat reports its increase only.
	config.TelemetryVerbosity = config.LogLevelDebug
	lowerings = 9
	got = nil
	heartbeat.Report(record(&got))
	assert.Equal(t, []submission{{"executed.propagation", nil, 4}}, executedPropagation(got), "heartbeat 3")

	got = nil
	heartbeat.Report(record(&got))
	assert.Empty(t, executedPropagation(got), "heartbeat 4")
}

func TestCount(t *testing.T) {
	// The handle of a metric is valid before the telemetry client starts. This
	// only checks that the submission does not panic.
	assert.NotPanics(t, func() {
		heartbeat.Count(instrumentation.Instance.TelemetryMetrics())("test.metric", nil, 1)
	})
}

func TestReportHeapTaintFailures(t *testing.T) {
	previous := config.TelemetryVerbosity
	config.TelemetryVerbosity = config.LogLevelInformation
	t.Cleanup(func() { config.TelemetryVerbosity = previous })
	telemetry.HeapTaintTrips.Store(1)
	telemetry.HeapTaintProbeFailures.Store(2)
	t.Cleanup(func() {
		telemetry.HeapTaintTrips.Store(0)
		telemetry.HeapTaintProbeFailures.Store(0)
	})
	var got []submission
	heartbeat.Report(record(&got))
	assert.Contains(t, got, submission{"taint.breaker.tripped", nil, 1})
	assert.Contains(t, got, submission{"taint.self_test.failure", nil, 2})
	assert.Zero(t, telemetry.HeapTaintTrips.Load())
	assert.Zero(t, telemetry.HeapTaintProbeFailures.Load())
}

func TestReportOwnerMetrics(t *testing.T) {
	previous := config.TelemetryVerbosity
	config.TelemetryVerbosity = config.LogLevelInformation
	t.Cleanup(func() {
		config.TelemetryVerbosity = previous
		for i := range telemetry.TaintDropped {
			telemetry.TaintDropped[i].Store(0)
		}
		telemetry.TaintedRequests.Store(0)
		telemetry.ServerWrapperMissing.Store(0)
	})
	for i := range telemetry.TaintDropped {
		telemetry.TaintDropped[i].Store(uint64(i + 1))
	}
	telemetry.TaintedRequests.Store(2)
	telemetry.ServerWrapperMissing.Store(3)
	var got []submission
	heartbeat.Report(record(&got))
	for i, reason := range telemetry.TaintDropReasons {
		assert.Contains(t, got, submission{"taint.dropped", []string{"reason:" + reason}, float64(i + 1)})
		assert.Zero(t, telemetry.TaintDropped[i].Load())
	}
	assert.Contains(t, got, submission{"request.owner.bound", nil, 2})
	assert.NotContains(t, got, submission{"request.tainted", nil, 2})
	assert.Contains(t, got, submission{"taint.wrapper.missing", nil, 3})
	assert.Zero(t, telemetry.TaintedRequests.Load())
	assert.Zero(t, telemetry.ServerWrapperMissing.Load())
}

func TestReportHeapTaintMemory(t *testing.T) {
	previous := config.TelemetryVerbosity
	previousProvider := telemetry.HeapTaintMemory()
	t.Cleanup(func() {
		config.TelemetryVerbosity = previous
		telemetry.SetHeapTaintMemory(previousProvider)
	})
	config.TelemetryVerbosity = config.LogLevelInformation

	want := []submission{
		{"taint.memory.mapped_bytes", nil, 1},
		{"taint.memory.live_bytes", []string{"kind:records"}, 2},
		{"taint.memory.live_bytes", []string{"kind:tables"}, 3},
		{"taint.memory.live_bytes", []string{"kind:queues"}, 4},
		{"taint.memory.live_bytes", []string{"kind:snapshots"}, 5},
		{"taint.memory.pending_bytes", nil, 6},
		{"taint.memory.lost_bytes", []string{"reason:retirement"}, 7},
		{"taint.memory.lost_bytes", []string{"reason:reclaim"}, 8},
		{"taint.memory.lost_bytes", []string{"reason:table"}, 9},
		{"taint.memory.lost_bytes", []string{"reason:slab_tail"}, 10},
	}
	telemetry.SetHeapTaintMemory(func(yield func(string, string, uint64)) {
		for _, s := range want {
			tag := ""
			if len(s.tags) != 0 {
				tag = s.tags[0]
			}
			yield(s.name, tag, uint64(s.value))
		}
	})
	var counts, gauges []submission
	metrics := heartbeat.Metrics{Count: record(&counts).Count, Gauge: record(&gauges).Gauge}
	telemetry.HeapTaintTrips.Store(1)
	t.Cleanup(func() { telemetry.HeapTaintTrips.Store(0) })
	heartbeat.Report(metrics)
	assert.Equal(t, want, gauges)
	assert.Contains(t, counts, submission{"taint.breaker.tripped", nil, 1})
	for _, s := range counts {
		assert.NotContains(t, []string{"taint.memory.mapped_bytes", "taint.memory.live_bytes", "taint.memory.pending_bytes", "taint.memory.lost_bytes"}, s.name)
	}

	telemetry.SetHeapTaintMemory(nil)
	gauges = nil
	heartbeat.Report(metrics)
	assert.Empty(t, gauges)
	telemetry.SetHeapTaintMemory(func(yield func(string, string, uint64)) { yield("unexpected", "", 1) })
	config.TelemetryVerbosity = config.LogLevelOff
	counts, gauges = nil, nil
	heartbeat.Report(metrics)
	assert.Empty(t, counts)
	assert.Empty(t, gauges)
}

func TestReportDroppedReports(t *testing.T) {
	previous := config.TelemetryVerbosity
	config.TelemetryVerbosity = config.LogLevelInformation
	t.Cleanup(func() { config.TelemetryVerbosity = previous })
	telemetry.DroppedReport.Store(3)
	t.Cleanup(func() { telemetry.DroppedReport.Store(0) })

	var got []submission
	heartbeat.Report(record(&got))
	var found bool
	for _, s := range got {
		if s.name == "report.dropped" {
			found = true
			assert.InDelta(t, 3.0, s.value, 0)
		}
	}
	assert.True(t, found, "report.dropped was not submitted")
	assert.Zero(t, telemetry.DroppedReport.Load(), "the counter is reset when submitted")
}
