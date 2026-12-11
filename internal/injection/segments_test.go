// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package injection

import (
	"testing"

	"github.com/DataDog/dd-iast-go/internal/evidence"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
)

func TestSegmentMarksAndForeignOrigins(t *testing.T) {
	source := model.Source{Origin: constants.OriginHttpRequestParameter, Name: "input", Value: "value"}
	marked := owner.Segment{Range: heapranges.Range{Off: 0, Len: 5, Marks: heapranges.SQLInjectionMark}, Source: source, Known: true}
	foreign := owner.Segment{Range: heapranges.Range{Off: 5, Len: 5}}
	unmarked := owner.Segment{Range: heapranges.Range{Off: 10, Len: 5, Origin: 1 << 46}, Source: source, Known: true}
	var sources []evidence.Source
	parts, found := partsFromSegments([]owner.Segment{marked, foreign}, &sources, make(map[heapranges.Origin]int), true)
	if found || len(parts) != 2 || parts[0].Source != 0 || len(parts[0].SecureMarks) != 1 || parts[0].SecureMarks[0] != constants.VulnerabilityTypeSqlInjection || parts[1].Source != evidence.Foreign {
		t.Fatalf("marked SQL parts: %+v, found=%v", parts, found)
	}
	sources = nil
	parts, found = partsFromSegments([]owner.Segment{marked, foreign, unmarked}, &sources, make(map[heapranges.Origin]int), true)
	if !found || len(sources) != 2 || parts[2].Source != 1 {
		t.Fatalf("mixed SQL parts: %+v, found=%v", parts, found)
	}
	sources = nil
	_, found = partsFromSegments([]owner.Segment{marked}, &sources, make(map[heapranges.Origin]int), false)
	if !found {
		t.Fatal("SQL mark suppressed a command finding")
	}
}
