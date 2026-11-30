// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build !goexperiment.arenas

package heaprangestest

import "testing"

func testArenaReuse(t *testing.T) {
	t.Run("arena memory", func(t *testing.T) { t.Skip("requires GOEXPERIMENT=arenas") })
}
