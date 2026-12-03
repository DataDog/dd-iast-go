// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"sync"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

var testSpans sync.Map

func testSpan(id uint64) *tracer.Span {
	span, _ := testSpans.LoadOrStore(id, &tracer.Span{})
	return span.(*tracer.Span)
}

func (t *table) start(id uint64) heapranges.Owner {
	return t.startSpan(testSpan(id), id)
}

func (t *table) finish(id uint64) {
	t.finishSpan(testSpan(id), id)
}
