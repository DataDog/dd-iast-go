// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"testing"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestTaintMemoryAccounting(t *testing.T) {
	t.Setenv("DD_IAST_ENABLED", "true")
	t.Setenv("DD_IAST_TELEMETRY_VERBOSITY", "OFF")
	t.Setenv(heapranges.EnvVarTrackingEnabled, "true")
	t.Setenv(heapranges.EnvVarMemoryLimit, "16777216")
	testReuse(t, "memory-accounting", "1", map[string]string{"memory-accounting": "memory-accounting"})
	testReuse(t, "memory-accounting", "4", map[string]string{
		"retire_publish_interleaving":   "retire_publish_interleaving",
		"slab_reservation_interleaving": "slab_reservation_interleaving",
		"slab_rollover_interleaving":    "slab_rollover_interleaving",
	})
}
