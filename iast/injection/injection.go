// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package injection detects SQL and command injection.
package injection

import (
	"context"
	"runtime"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"

	"github.com/DataDog/dd-iast-go/internal/evidence"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	"github.com/DataDog/dd-iast-go/internal/vulnerability"
)

// The woven standard library can run before this package's coverage metadata is ready.
var hooksReady atomic.Bool
var sqlWoven, commandWoven bool

func hasTaint(value string) bool {
	if len(value) == 0 {
		return false
	}
	p := unsafe.Pointer(unsafe.StringData(value)) //nolint:gosec // The string remains live for the call.
	result := heapranges.MayHaveTaint(p, uintptr(len(value))) && heapranges.Any(p, uintptr(len(value)))
	runtime.KeepAlive(value)
	return result
}

func attributed(ctx context.Context, value string, sources *[]evidence.Source, indexes map[heapranges.Origin]int, sql bool) ([]evidence.Part, bool) {
	var storage [heapranges.MaxRanges]owner.Segment
	p := unsafe.Pointer(unsafe.StringData(value)) //nolint:gosec // The string remains live for the call.
	segments := owner.Attribute(ctx, p, uintptr(len(value)), storage[:0])
	parts, found := partsFromSegments(segments, sources, indexes, sql)
	runtime.KeepAlive(value)
	return parts, found
}

func partsFromSegments(segments []owner.Segment, sources *[]evidence.Source, indexes map[heapranges.Origin]int, sql bool) ([]evidence.Part, bool) {
	parts := make([]evidence.Part, 0, len(segments))
	found := false
	for _, segment := range segments {
		part := evidence.Part{Start: int(segment.Range.Off), End: int(segment.Range.Off) + int(segment.Range.Len), Source: evidence.Foreign, Sensitive: uint64(segment.Range.Origin)&(1<<54) != 0}
		if segment.Known {
			key := segment.Range.Origin & ((1 << 54) - 1)
			index, ok := indexes[key]
			if !ok {
				index = len(*sources)
				indexes[key] = index
				*sources = append(*sources, evidence.Source{Origin: segment.Source.Origin, Name: segment.Source.Name, Value: segment.Source.Value, Truncated: segment.Source.Truncated})
			}
			part.Source = index
			(*sources)[index].Sensitive = (*sources)[index].Sensitive || part.Sensitive
			if sql && segment.Range.Marks&heapranges.SQLInjectionMark != 0 {
				part.SecureMarks = []constants.VulnerabilityType{constants.VulnerabilityTypeSqlInjection}
			} else {
				found = true
			}
		}
		parts = append(parts, part)
	}
	return parts, found
}

// ReportSQL checks a query before it reaches a database driver.
func ReportSQL(ctx context.Context, query string, hook uint8) {
	if consumeProbe(hook) {
		return
	}
	defer heapranges.Recover("SQL sink")
	if !heapranges.Enabled() || !hasTaint(query) {
		return
	}
	owner.WithSpan(ctx, func(span *tracer.Span) {
		vulnerability.ReportTainted(span, constants.VulnerabilityTypeSqlInjection, func() (*model.Evidence, []model.Source, bool) {
			input := evidence.SQL{Query: query}
			parts, found := attributed(ctx, query, &input.Sources, make(map[heapranges.Origin]int), true)
			if !found {
				return nil, nil, false
			}
			input.Parts = parts
			return evidence.BuildSQL(input)
		}, &telemetry.ExecutedSink.SqlInjection, sqlFrames()...)
	})
}

// ReportCommand checks a command before it starts.
func ReportCommand(ctx context.Context, path string, args []string) {
	if consumeProbe(9) {
		return
	}
	defer heapranges.Recover("command sink")
	if !heapranges.Enabled() || len(args) > 65536 {
		return
	}
	tainted := hasTaint(path)
	for _, arg := range args {
		if hasTaint(arg) {
			tainted = true
			break
		}
	}
	if !tainted {
		return
	}
	owner.WithSpan(ctx, func(span *tracer.Span) {
		vulnerability.ReportTainted(span, constants.VulnerabilityTypeCommandInjection, func() (*model.Evidence, []model.Source, bool) {
			input := evidence.Command{}
			found := false
			words := args
			if len(words) != 0 && len(path) != 0 && len(words[0]) != 0 && path == words[0] && unsafe.StringData(path) == unsafe.StringData(words[0]) { //nolint:gosec // Both strings remain live during the comparison.
				words = words[1:]
			}
			partCount := 0
			indexes := make(map[heapranges.Origin]int)
			for _, word := range append([]string{path}, words...) {
				parts, owned := attributed(ctx, word, &input.Sources, indexes, false)
				partCount += len(parts)
				if partCount > 65536 || len(input.Sources) > 65536 {
					return nil, nil, false
				}
				input.Words = append(input.Words, evidence.Word{Text: word, Parts: parts})
				found = found || owned
			}
			if !found {
				return nil, nil, false
			}
			return evidence.BuildCommand(input)
		}, &telemetry.ExecutedSink.CommandInjection, commandFrames()...)
	})
}

func sqlFrames() []vulnerability.SkipFrame {
	frames := commonFrames("ReportSQL")
	for _, class := range []string{"*DB", "*Tx", "*Conn"} {
		for _, method := range []string{"Query", "QueryContext", "QueryRow", "QueryRowContext", "Exec", "ExecContext", "Prepare", "PrepareContext"} {
			frames = append(frames, vulnerability.SkipFrame{Namespace: "database/sql", ClassName: class, Function: method})
		}
	}
	return frames
}

func commandFrames() []vulnerability.SkipFrame {
	return append(commonFrames("ReportCommand"),
		vulnerability.SkipFrame{Namespace: "os/exec", ClassName: "*Cmd", Function: "Start"},
		vulnerability.SkipFrame{Namespace: "os/exec", ClassName: "*Cmd", Function: "Run"},
		vulnerability.SkipFrame{Namespace: "os/exec", ClassName: "*Cmd", Function: "Output"},
		vulnerability.SkipFrame{Namespace: "os/exec", ClassName: "*Cmd", Function: "CombinedOutput"},
	)
}

func commonFrames(report string) []vulnerability.SkipFrame {
	return []vulnerability.SkipFrame{
		{Namespace: "github.com/DataDog/dd-iast-go/internal/taint/owner", ClassName: "*table", Function: "withSpan"},
		{Namespace: "github.com/DataDog/dd-iast-go/internal/taint/owner", Function: "WithSpan"},
		{Namespace: "github.com/DataDog/dd-iast-go/iast/injection", Function: report},
	}
}
