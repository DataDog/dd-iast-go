// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package injection holds the code that the injection detections share.
package injection

import (
	"context"
	"runtime"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/evidence"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	"github.com/DataDog/dd-iast-go/internal/vulnerability"
)

// HasTaint reports whether value has a tainted range of any request.
func HasTaint(value string) bool {
	if len(value) == 0 {
		return false
	}
	p := unsafe.Pointer(unsafe.StringData(value)) //nolint:gosec // The string remains live for the call.
	result := heapranges.MayHaveTaint(p, uintptr(len(value))) && heapranges.Any(p, uintptr(len(value)))
	runtime.KeepAlive(value)
	return result
}

// Attributed returns the tainted parts of value, and true when the current
// request owns a part that is not marked safe for the sink.
func Attributed(ctx context.Context, value string, sources *[]evidence.Source, indexes map[heapranges.Origin]int, cache map[heapranges.Origin]model.Source, sql bool) ([]evidence.Part, bool) {
	var storage [heapranges.MaxRanges]owner.Segment
	p := unsafe.Pointer(unsafe.StringData(value)) //nolint:gosec // The string remains live for the call.
	segments := owner.AttributeCached(ctx, p, uintptr(len(value)), storage[:0], cache)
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

// Frames returns the frames between a sink and the report function of pkg.
func Frames(pkg, report string) []vulnerability.SkipFrame {
	return []vulnerability.SkipFrame{
		{Namespace: "github.com/DataDog/dd-iast-go/internal/taint/owner", ClassName: "*table", Function: "withSpan"},
		{Namespace: "github.com/DataDog/dd-iast-go/internal/taint/owner", Function: "WithSpan"},
		{Namespace: pkg, Function: report},
	}
}
