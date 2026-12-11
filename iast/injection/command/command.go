// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package command detects command injection.
package command

import (
	"context"
	"os/exec"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"

	"github.com/DataDog/dd-iast-go/internal/evidence"
	"github.com/DataDog/dd-iast-go/internal/injection"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	"github.com/DataDog/dd-iast-go/internal/vulnerability"
)

// hooksReady gates the woven hooks. It stays false when taint tracking is off,
// and until this package's coverage metadata is ready: the woven standard
// library can run before.
var hooksReady atomic.Bool
var woven bool

// maxArguments is the count of arguments from which a command is not
// inspected. The words of the evidence are the path, the arguments after the
// first, and in some cases the first argument: 65536 arguments can exceed the
// limit of the evidence.
const maxArguments = 65536

// ReportCommand checks a command before it starts.
func ReportCommand(ctx context.Context, path string, args []string) {
	if injection.ConsumeProbe(injection.CommandHook) {
		return
	}
	defer heapranges.Recover("command sink")
	if !heapranges.Enabled() {
		return
	}
	dropped := owner.WithSpan(ctx, func(span *tracer.Span) {
		if !vulnerability.RecordSink(span, &telemetry.ExecutedSink.CommandInjection) || len(args) >= maxArguments {
			return
		}
		if !hasTaint(path, args) {
			return
		}
		vulnerability.ReportTainted(span, constants.VulnerabilityTypeCommandInjection, func() (*model.Evidence, []model.Source, bool) {
			input := evidence.Command{}
			found := false
			partCount := 0
			indexes := make(map[heapranges.Origin]int)
			cache := make(map[heapranges.Origin]model.Source)
			add := func(word string, redact bool) bool {
				parts, owned := injection.Attributed(ctx, word, &input.Sources, indexes, cache, false)
				partCount += len(parts)
				if partCount > 65536 || len(input.Sources) > 65536 {
					return false
				}
				input.Words = append(input.Words, evidence.Word{Text: word, Parts: parts, Redact: redact})
				found = found || owned
				return true
			}
			if !add(path, false) {
				return nil, nil, false
			}
			for _, word := range args[min(1, len(args)):] {
				if !add(word, false) {
					return nil, nil, false
				}
			}
			// A tainted first argument that is not the path goes last: the redaction
			// of command arguments reads the words by position, from the path.
			if len(args) > 0 && injection.HasTaint(args[0]) && (path != args[0] || unsafe.StringData(path) != unsafe.StringData(args[0])) { //nolint:gosec // Both strings remain live during the comparison.
				if !add(args[0], true) {
					return nil, nil, false
				}
			}
			if !found {
				return nil, nil, false
			}
			return evidence.BuildCommand(input)
		}, nil, frames()...)
	})
	if dropped != nil && len(args) < maxArguments && hasTaint(path, args) {
		dropped.Add(1)
	}
}

func hasTaint(path string, args []string) bool {
	if injection.HasTaint(path) {
		return true
	}
	for _, arg := range args {
		if injection.HasTaint(arg) {
			return true
		}
	}
	return false
}

func frames() []vulnerability.SkipFrame {
	return append(injection.Frames("github.com/DataDog/dd-iast-go/iast/injection/command", "ReportCommand"),
		vulnerability.SkipFrame{Namespace: "os/exec", ClassName: "*Cmd", Function: "Start"},
		vulnerability.SkipFrame{Namespace: "os/exec", ClassName: "*Cmd", Function: "Run"},
		vulnerability.SkipFrame{Namespace: "os/exec", ClassName: "*Cmd", Function: "Output"},
		vulnerability.SkipFrame{Namespace: "os/exec", ClassName: "*Cmd", Function: "CombinedOutput"},
	)
}

func init() {
	if woven {
		telemetry.InstrumentedSink[constants.VulnerabilityTypeCommandInjection].Add(1)
	}
	if !heapranges.Enabled() {
		return
	}
	hooksReady.Store(true)
	defer heapranges.Recover("sink probe")
	if reason := probeSinks(); reason != "" {
		telemetry.HeapTaintProbeFailures.Add(1)
		heapranges.Trip(reason)
	}
}

func probeSinks() string {
	if !injection.Probe(injection.CommandHook, func() error { _ = (&exec.Cmd{}).Start(); return nil }) {
		return "sink probe: Cmd.Start"
	}
	return ""
}
