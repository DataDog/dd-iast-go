// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package evidence

import (
	"strings"

	"github.com/DataDog/dd-iast-go/internal/config"
)

func mask(n int) string {
	return strings.Repeat("*", maskLength(n, config.TruncationMaxValue))
}

func maskLength(n int, limit uint64) int {
	if n <= 0 {
		return 0
	}
	if uint64(n) <= limit {
		return n
	}
	// Search in int space so that large limits need no narrowing conversion.
	low, high := 0, n
	for low < high {
		mid := low + (high-low)/2
		if uint64(mid) <= limit { //nolint:gosec // The search bounds are non-negative.
			low = mid + 1
		} else {
			high = mid
		}
	}
	return low
}
