// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"testing"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestTaintMemoryLimitAndNoWaiting(t *testing.T) {
	testReuse(t, "memory-limit", "1", map[string]string{"refiller and pool exhaustion": "limit", "reuse without bump allocation": "reuse", "lost capacity": "lost"})
	for _, tc := range []struct{ name, limit string }{{"default", "67108864"}, {"minimum", "1048576"}} {
		t.Run(tc.name+" queue budget", func(t *testing.T) {
			t.Setenv("DD_IAST_ENABLED", "true")
			t.Setenv("DD_IAST_TELEMETRY_VERBOSITY", "OFF")
			t.Setenv(heapranges.EnvVarTrackingEnabled, "true")
			t.Setenv(heapranges.EnvVarMemoryLimit, tc.limit)
			testReuse(t, "live-queues", "128", map[string]string{tc.name: tc.name})
		})
	}
}
