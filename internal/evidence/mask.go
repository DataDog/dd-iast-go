// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package evidence

import (
	"math"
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
	if limit < uint64(n) && limit < uint64(math.MaxInt) {
		return int(limit) + 1
	}
	return n
}
