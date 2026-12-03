// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package evidence

import (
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
