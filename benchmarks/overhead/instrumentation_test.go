// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package overhead_test

import (
	"bufio"
	"crypto/md5" //nolint:gosec // Test that only the instrumented variant reports a weak hash.
	"os"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
)

// The runner sets DD_IAST_BENCH_EXPECT ("control" or "iast"),
// DD_IAST_BENCH_TOOL (the tool that built the variants) and
// DD_IAST_BENCH_TAINT (its taint tracking mode) to validate each variant
// before it measures it.

func TestControlVariant(t *testing.T) {
	if os.Getenv("DD_IAST_BENCH_EXPECT") != "control" {
		t.Skip("variant validation is run by the overhead benchmark runner")
	}
	// The control variant does not import dd-iast-go in its tool file. With
	// otelc, the rule that marks the build as instrumented is a dd-iast-go rule,
	// so build.Tool() is empty. With Orchestrion, the marker is a directive that
	// Orchestrion always applies.
	if tool := os.Getenv("DD_IAST_BENCH_TOOL"); tool == build.ToolOrchestrion && build.Tool() != tool {
		t.Fatalf("control variant was built with %q, want %q", build.Tool(), tool)
	}
	mt := mocktracer.Start()
	t.Cleanup(mt.Stop)
	_ = md5.Sum([]byte("instrumentation probe")) //nolint:gosec // Test that only the instrumented variant reports a weak hash.
	if got := len(mt.FinishedSpans()); got != 0 {
		t.Fatalf("control weak hash unexpectedly produced %d spans", got)
	}
}

func TestWovenVariant(t *testing.T) {
	if os.Getenv("DD_IAST_BENCH_EXPECT") != "iast" {
		t.Skip("variant validation is run by the overhead benchmark runner")
	}
	if tool := os.Getenv("DD_IAST_BENCH_TOOL"); build.Tool() != tool {
		t.Fatalf("IAST variant was built with %q, want %q", build.Tool(), tool)
	}
	// Without this check, a run gives the numbers of one mode with the name of
	// another mode: on a platform with no taint tracking, or with a switch that
	// the process got from the environment of the runner.
	if mode := os.Getenv("DD_IAST_BENCH_TAINT"); heapranges.Enabled() != taintExpected() {
		t.Fatalf("taint tracking active = %t in mode %q", heapranges.Enabled(), mode)
	}

	mt := mocktracer.Start()
	t.Cleanup(mt.Stop)
	_ = md5.Sum([]byte("instrumentation probe")) //nolint:gosec // Test that only the instrumented variant reports a weak hash.
	finished := mt.FinishedSpans()
	if len(finished) != 1 {
		t.Fatalf("weak-hash aspect produced %d spans, want 1", len(finished))
	}
}

// TestTaintedWorkloads checks the taint of the request workloads in the woven variant: a workload that taints
// nothing gives a number that looks good. In mode "on", the query of each request must give 1 SQL injection
// with all its request values. In mode "sampled-out", the request must give no finding.
func TestTaintedWorkloads(t *testing.T) {
	mode := os.Getenv("DD_IAST_BENCH_TAINT")
	if os.Getenv("DD_IAST_BENCH_EXPECT") != "iast" || (mode != "on" && mode != "sampled-out") {
		t.Skip("the overhead benchmark runner runs this test with taint tracking on")
	}
	workloads := []struct {
		name    string
		request *sinkRequest
		parts   int
	}{{"TracedRequest", newTracedRequest(), 3}}
	if mode == "on" {
		workloads = append(workloads, struct {
			name    string
			request *sinkRequest
			parts   int
		}{"SQLSink/parts-10", newSQLSinkRequest(10), 10})
	}
	for _, workload := range workloads {
		t.Run(workload.name, func(t *testing.T) {
			mt := mocktracer.Start()
			t.Cleanup(mt.Stop)
			workload.request.capture = true
			reader := strings.NewReader("")
			if err := workload.request.serve(reader, bufio.NewReader(reader)); err != nil {
				t.Fatal(err)
			}
			findings := workload.request.findings
			if mode == "sampled-out" {
				if len(findings) != 0 {
					t.Fatalf("a request that is not sampled gave findings: %+v", findings)
				}
				return
			}
			if len(findings) != 1 || findings[0].Type != constants.VulnerabilityTypeSqlInjection {
				t.Fatalf("findings = %+v, want 1 SQL injection", findings)
			}
			tainted := 0
			for _, part := range findings[0].Evidence.ValueParts {
				if part.SourceIndex != nil {
					tainted++
				}
			}
			if tainted != workload.parts {
				t.Fatalf("the finding has %d tainted parts, want %d: %+v", tainted, workload.parts, findings[0].Evidence.ValueParts)
			}
		})
	}
}
