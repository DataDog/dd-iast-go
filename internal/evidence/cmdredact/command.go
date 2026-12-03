// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package cmdredact identifies command arguments that must be redacted.
package cmdredact

import (
	"path/filepath"
	"regexp"
)

func Sensitive(words []string, pattern *regexp.Regexp) []bool {
	result := make([]bool, len(words))
	keep := 1
	if len(words) > 0 {
		name := filepath.Base(words[0])
		if name == "sudo" || name == "doas" {
			keep = 2
		}
	}
	for i, word := range words {
		result[i] = i >= keep || (pattern != nil && pattern.MatchString(word))
	}
	return result
}
