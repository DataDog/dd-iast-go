// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package linedirective

import (
	"runtime"
	"strings"
)

// PathMatches checks a reported path against a slash-separated directive path.
func PathMatches(got, want string) bool {
	return pathMatches(runtime.GOOS, got, want)
}

func pathMatches(goos, got, want string) bool {
	if !strings.HasPrefix(want, "/") {
		return false
	}
	if got == want {
		return true
	}
	return goos == "windows" && strings.HasSuffix(strings.ReplaceAll(got, `\`, "/"), want)
}
