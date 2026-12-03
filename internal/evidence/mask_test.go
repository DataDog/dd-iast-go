// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package evidence

import (
	"math"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/stretchr/testify/require"
)

func TestMaskIsBounded(t *testing.T) {
	previous := config.TruncationMaxValue
	t.Cleanup(func() { config.TruncationMaxValue = previous })
	config.TruncationMaxValue = 8
	require.Empty(t, mask(0))
	require.Equal(t, "***", mask(3))
	require.Equal(t, "********", mask(8))
	require.Equal(t, "*********", mask(10<<20))
}

func TestMaskLengthIntegerBounds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		n     int
		limit uint64
		want  int
	}{
		{"negative input", -1, 0, 0},
		{"zero limit", 1, 0, 1},
		{"below limit", 3, 8, 3},
		{"above limit", 10, 8, 9},
		{"32-bit boundary", math.MaxInt, uint64(math.MaxInt32) - 1, math.MaxInt32},
		{"maximum input and smaller limit", math.MaxInt, uint64(math.MaxInt) - 1, math.MaxInt},
		{"maximum int limit", math.MaxInt, uint64(math.MaxInt), math.MaxInt},
		{"limit above maximum int", 3, uint64(math.MaxInt) + 1, 3},
		{"maximum uint64 limit", 3, math.MaxUint64, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, maskLength(tc.n, tc.limit))
		})
	}
	expected := int64(math.MaxInt32)
	if uint64(math.MaxInt) > uint64(math.MaxInt32) {
		expected++
	}
	require.Equal(t, expected, int64(maskLength(math.MaxInt, uint64(math.MaxInt32))))
}
