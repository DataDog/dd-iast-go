// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package sql detects SQL injection.
package sql

import (
	"context"
	"sync/atomic"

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

// ReportSQL checks a query before it reaches a database driver.
func ReportSQL(ctx context.Context, query string, hook uint8) {
	if hook < injection.SQLHooks && injection.ConsumeProbe(hook) {
		return
	}
	defer heapranges.Recover("SQL sink")
	if !heapranges.Enabled() {
		return
	}
	dropped := owner.WithSpan(ctx, func(span *tracer.Span) {
		if !vulnerability.RecordSink(span, &telemetry.ExecutedSink.SqlInjection) || !injection.HasTaint(query) {
			return
		}
		vulnerability.ReportTainted(span, constants.VulnerabilityTypeSqlInjection, func() (*model.Evidence, []model.Source, bool) {
			input := evidence.SQL{Query: query}
			parts, found := injection.Attributed(ctx, query, &input.Sources, make(map[heapranges.Origin]int), make(map[heapranges.Origin]model.Source), true)
			if !found {
				return nil, nil, false
			}
			input.Parts = parts
			return evidence.BuildSQL(input)
		}, nil, frames()...)
	})
	if dropped != nil && injection.HasTaint(query) {
		dropped.Add(1)
	}
}

func frames() []vulnerability.SkipFrame {
	frames := injection.Frames("github.com/DataDog/dd-iast-go/iast/injection/sql", "ReportSQL")
	for _, class := range []string{"*DB", "*Tx", "*Conn"} {
		for _, method := range []string{"Query", "QueryContext", "QueryRow", "QueryRowContext", "Exec", "ExecContext", "Prepare", "PrepareContext"} {
			frames = append(frames, vulnerability.SkipFrame{Namespace: "database/sql", ClassName: class, Function: method})
		}
	}
	return frames
}
