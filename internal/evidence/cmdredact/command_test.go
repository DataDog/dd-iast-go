// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package cmdredact

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCommandRedaction(t *testing.T) {
	pattern := regexp.MustCompile(`(?i)secret`)
	for _, test := range []struct {
		words []string
		want  []bool
	}{
		{[]string{"sh", "-c", "data"}, []bool{false, true, true}},
		{[]string{"sudo", "rm", "data"}, []bool{false, false, true}},
		{[]string{"/usr/bin/doas", "ls", "-la"}, []bool{false, false, true}},
		{[]string{"mysql", "-pS3cret"}, []bool{false, true}},
		{[]string{"secret"}, []bool{true}},
	} {
		require.Equal(t, test.want, Sensitive(test.words, pattern))
	}
}
