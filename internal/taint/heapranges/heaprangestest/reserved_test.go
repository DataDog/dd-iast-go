// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"testing"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func TestReservedEntryValues(t *testing.T) {
	testReuse(t, "reserved", "2", map[string]string{
		"private": "private", "poison": "poison", "inline clear and copy": "inline",
		"dead private": "death-private", "dead poison": "death-poison", "span poison reset": "death-span", "table span reuse": "table-span-reuse", "inline span reuse": "inline-span-reuse", "ordinary span": "ordinary",
		"sensitive span": "sensitive", "unknown span": "unknown",
	})
	t.Run("mismatched table trips breaker", func(t *testing.T) {
		t.Setenv("DD_IAST_ENABLED", "true")
		t.Setenv("DD_IAST_TELEMETRY_VERBOSITY", "OFF")
		t.Setenv(heapranges.EnvVarTrackingEnabled, "true")
		testReuse(t, "reserved-breaker", "2", map[string]string{"mismatched table": "invariant"})
	})
	if knobs.FreegcEnabled != nil && knobs.FreegcEnabled() {
		testReuse(t, "reserved", "1", map[string]string{"freegc private": "freegc-private", "freegc poison": "freegc-poison"})
	}
}
