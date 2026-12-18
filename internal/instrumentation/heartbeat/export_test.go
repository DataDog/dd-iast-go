// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heartbeat

import "testing"

// SetExecutedLowerings makes [Report] read the runtime count of hook invocations from count, as in a process
// that sent no heartbeat, until the test ends.
func SetExecutedLowerings(t *testing.T, count func() uint64) {
	t.Helper()
	previous, reported := executedLowerings, reportedLowerings.Swap(0)
	executedLowerings = count
	t.Cleanup(func() {
		executedLowerings = previous
		reportedLowerings.Store(reported)
	})
}
