// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package heartbeat reports the IAST telemetry metrics of
// [github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry] at each
// telemetry heartbeat. It is not in the telemetry package, so that the
// telemetry package stays dependency-free (see its documentation).
package heartbeat

import (
	"sync/atomic"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// reportedDroppedWrites is the runtime count of dropped labels at the last heartbeat. The runtime count never resets.
var reportedDroppedWrites atomic.Uint64

// reportedLowerings is the runtime count of hook invocations at the last heartbeat. The runtime count never resets.
var reportedLowerings atomic.Uint64

// executedLowerings is a variable so that a test can give its own count.
var executedLowerings = heapranges.ExecutedLowerings

// The runtime hooks are on the path of each string operation: they count only when the heartbeat reports the value.
func init() { heapranges.SetExecutedCount(config.TelemetryVerbosity == config.LogLevelDebug) }

// CountFunc submits value to the count metric name of the IAST telemetry
// namespace, with tags.
type CountFunc func(name string, tags []string, value float64)

// Count returns a [CountFunc] that submits the metrics to c.
func Count(c instrumentation.TelemetryMetrics) CountFunc {
	return func(name string, tags []string, value float64) {
		c.Count(instrumentation.TelemetryNamespaceIAST, name, tags).Submit(value)
	}
}

// GaugeFunc submits a gauge metric in the IAST telemetry namespace.
type GaugeFunc func(name string, tags []string, value float64)

// Gauge returns a [GaugeFunc] that submits metrics to c.
func Gauge(c instrumentation.TelemetryMetrics) GaugeFunc {
	return func(name string, tags []string, value float64) {
		c.Gauge(instrumentation.TelemetryNamespaceIAST, name, tags).Submit(value)
	}
}

// Metrics provides the heartbeat metric submission functions.
type Metrics struct {
	Count CountFunc
	Gauge GaugeFunc
}

// Report submits the IAST telemetry metrics, as configured by
// [config.TelemetryVerbosity]. The build-time metrics are submitted at each
// heartbeat (they do not change). The run-time counts are reset to zero when
// they are submitted, so each heartbeat submits the counts since the previous
// one. A metric with a zero count is not submitted (except
// "instrumented.propagation").
func Report(metrics Metrics) {
	if config.TelemetryVerbosity == config.LogLevelOff {
		return
	}
	count := metrics.Count

	for i := range telemetry.InstrumentedSource {
		cnt := telemetry.InstrumentedSource[i].Load()
		if cnt == 0 {
			continue
		}
		origin := constants.Origin(i)
		count("instrumented.source", []string{instrumentation.TelemetryTagSourceType + ":" + origin.String()}, float64(cnt))
	}
	count("instrumented.propagation", nil, float64(telemetry.InstrumentedPropagation.Load()))
	for i := range telemetry.InstrumentedSink {
		cnt := telemetry.InstrumentedSink[i].Load()
		if cnt == 0 {
			continue
		}
		vulnType := constants.VulnerabilityType(i)
		count("instrumented.sink", []string{instrumentation.TelemetryTagVulnerabilityType + ":" + vulnType.String()}, float64(cnt))
	}

	// The 2 tainted metrics use 1 read of the counter, so that they have the same value in a heartbeat.
	var tainted uint64
	if config.TelemetryVerbosity >= config.LogLevelInformation {
		tainted = telemetry.RequestTainted.Swap(0)
		if tainted != 0 {
			count("request.tainted", nil, float64(tainted))
		}
	}
	for origin, counter := range telemetry.ExecutedSource.Each {
		cnt := counter.Swap(0)
		if cnt == 0 {
			continue
		}
		count("executed.source", []string{instrumentation.TelemetryTagSourceType + ":" + origin.String()}, float64(cnt))
	}
	for vulnType, counter := range telemetry.ExecutedSink.Each {
		cnt := counter.Swap(0)
		if cnt == 0 {
			continue
		}
		count("executed.sink", []string{instrumentation.TelemetryTagVulnerabilityType + ":" + vulnType.String()}, float64(cnt))
	}

	if cnt := telemetry.DroppedReport.Swap(0); cnt != 0 {
		count("report.dropped", nil, float64(cnt))
	}
	if cnt := telemetry.HeapTaintTrips.Swap(0); cnt != 0 {
		count("taint.breaker.tripped", nil, float64(cnt))
	}
	if cnt := telemetry.HeapTaintProbeFailures.Swap(0); cnt != 0 {
		count("taint.self_test.failure", nil, float64(cnt))
	}
	if dropped := heapranges.DroppedWrites(); dropped != 0 {
		telemetry.TaintDropped[telemetry.TaintBudget].Add(dropped - reportedDroppedWrites.Swap(dropped))
	}
	for i := range telemetry.TaintDropped {
		if cnt := telemetry.TaintDropped[i].Swap(0); cnt != 0 {
			count("taint.dropped", []string{"reason:" + telemetry.TaintDropReasons[i]}, float64(cnt))
		}
	}
	if cnt := telemetry.TaintedRequests.Swap(0); cnt != 0 {
		count("request.owner.bound", nil, float64(cnt))
	}
	if cnt := telemetry.ServerWrapperMissing.Swap(0); cnt != 0 {
		count("taint.wrapper.missing", nil, float64(cnt))
	}
	if provider := telemetry.HeapTaintMemory(); provider != nil {
		provider(func(name, tag string, value uint64) {
			var tags []string
			if tag != "" {
				tags = []string{tag}
			}
			metrics.Gauge(name, tags, float64(value))
		})
	}

	if config.TelemetryVerbosity != config.LogLevelDebug {
		return
	}
	if tainted != 0 {
		count("executed.tainted", nil, float64(tainted))
	}
	cnt := telemetry.ExecutedPropagation.Swap(0)
	if n := executedLowerings(); n != 0 {
		cnt += n - reportedLowerings.Swap(n)
	}
	if cnt != 0 {
		count("executed.propagation", nil, float64(cnt))
	}
}
