// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sources

import (
	"testing"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

func TestCountPathParameterHooks(t *testing.T) {
	counter := &telemetry.InstrumentedSource[constants.OriginHttpRequestPathParameter]
	before := counter.Load()
	t.Cleanup(func() { counter.Store(before) })
	var others [len(telemetry.InstrumentedSource)]uint64
	for i := range telemetry.InstrumentedSource {
		others[i] = telemetry.InstrumentedSource[i].Load()
	}

	CountPathParameterHooks(3)
	CountPathParameterHooks(2)

	if got := counter.Load() - before; got != 5 {
		t.Errorf("the count of path parameter sources rose by %d, want 5", got)
	}
	for i := range telemetry.InstrumentedSource {
		if origin := constants.Origin(i); origin != constants.OriginHttpRequestPathParameter && telemetry.InstrumentedSource[i].Load() != others[i] {
			t.Errorf("the count of %v sources changed", origin)
		}
	}
}
