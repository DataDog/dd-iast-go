// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package config

import (
	"testing"

	"github.com/DataDog/dd-iast-go/internal/config/parser"
	"github.com/stretchr/testify/require"
)

func TestRedactionPatternsIgnoreCase(t *testing.T) {
	for _, name := range []string{"Authorization", "X-Auth-Token", "API_KEY"} {
		require.True(t, defaultRedactionNamePattern.MatchString(name), name)
	}
	for _, value := range []string{"Bearer Abc123", "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"} {
		require.True(t, defaultRedactionValuePattern.MatchString(value), value)
	}
	pattern, err := parser.ParseRegexpCaseInsensitive("secret")
	require.NoError(t, err)
	require.True(t, pattern.MatchString("X-Secret"))
	pattern, err = parser.ParseRegexp("secret")
	require.NoError(t, err)
	require.False(t, pattern.MatchString("X-Secret"))
}
