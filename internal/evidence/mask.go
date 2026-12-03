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
	if n <= 0 {
		return ""
	}
	if uint64(n) > config.TruncationMaxValue {
		n = int(config.TruncationMaxValue) + 1 //nolint:gosec // The limit is less than n.
	}
	return strings.Repeat("*", n)
}
