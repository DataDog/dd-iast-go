// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package evidence

import (
	"encoding/json"
	"regexp"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/stretchr/testify/require"
)

func testSettings(t *testing.T) {
	t.Helper()
	redaction, max, name, value := config.RedactionEnabled, config.MaxRangeCount, config.RedactionNamePattern, config.RedactionValuePattern
	t.Cleanup(func() {
		config.RedactionEnabled, config.MaxRangeCount, config.RedactionNamePattern, config.RedactionValuePattern = redaction, max, name, value
	})
	config.RedactionEnabled, config.MaxRangeCount = true, 10
	config.RedactionNamePattern, config.RedactionValuePattern = regexp.MustCompile(`(?i)authorization`), regexp.MustCompile(`(?i)bearer\s+\w+`)
}

func TestSQLRedactionOfCommentBodies(t *testing.T) {
	testSettings(t)
	query := "SELECT col/*secret*/ FROM users WHERE name='private'"
	evidence, sources, ok := BuildSQL(SQL{Query: query, Parts: []Part{{Start: 7, End: 10, Source: 0}}, Sources: []Source{{Name: "name", Value: "col"}}})
	require.True(t, ok)
	payload, err := json.Marshal(struct {
		E any
		S any
	}{evidence, sources})
	require.NoError(t, err)
	require.NotContains(t, string(payload), "secret")
	require.NotContains(t, string(payload), "private")
	require.Contains(t, string(payload), "col")
}

func TestSensitiveSourcesAreRedacted(t *testing.T) {
	testSettings(t)
	evidence, sources, ok := BuildSQL(SQL{Query: "SELECT hello", Parts: []Part{{Start: 7, End: 12, Source: 0}}, Sources: []Source{{Name: "Authorization", Value: "hello"}}})
	require.True(t, ok)
	payload, err := json.Marshal(struct {
		E any
		S any
	}{evidence, sources})
	require.NoError(t, err)
	require.NotContains(t, string(payload), "hello")
	require.NotContains(t, string(payload), "Authorization")
}

func TestInvalidPartsAreRejected(t *testing.T) {
	testSettings(t)
	for _, part := range []Part{{Start: 0, End: 0, Source: 0}, {Start: -1, End: 1, Source: 0}, {Start: 0, End: 2, Source: 1}} {
		_, _, ok := BuildSQL(SQL{Query: "x", Parts: []Part{part}, Sources: []Source{{Value: "x"}}})
		require.False(t, ok)
	}
	for _, parts := range [][]Part{{{Start: 2, End: 3, Source: 0}, {Start: 0, End: 1, Source: 0}}, {{Start: 0, End: 2, Source: 0}, {Start: 1, End: 3, Source: 0}}} {
		_, _, ok := BuildSQL(SQL{Query: "abc", Parts: parts, Sources: []Source{{Value: "abc"}}})
		require.False(t, ok)
	}
}

func TestForeignPartsStayRedactedWhenDisabled(t *testing.T) {
	testSettings(t)
	config.RedactionEnabled = false
	input := SQL{Query: "SELECT aaa bbb", Parts: []Part{{Start: 7, End: 10, Source: 0, Sensitive: true}, {Start: 11, End: 14, Source: Foreign}}, Sources: []Source{{Name: "Authorization", Value: "aaa", Sensitive: true}}}
	e, sources, ok := BuildSQL(input)
	require.True(t, ok)
	require.Equal(t, "aaa", sources[0].Value)
	var tainted, foreign bool
	for _, part := range e.ValueParts {
		if part.SourceIndex != nil {
			tainted = true
			require.Equal(t, "aaa", part.Value)
			require.False(t, part.Redacted)
		} else if part.Redacted {
			foreign = true
			require.Equal(t, "***", part.Pattern)
		}
	}
	require.True(t, tainted)
	require.True(t, foreign)
}

func TestCommandArgumentsAreRedacted(t *testing.T) {
	testSettings(t)
	evidence, sources, ok := BuildCommand(Command{Words: []Word{{Text: "mysql"}, {Text: "-pS3cret", Parts: []Part{{Start: 2, End: 8, Source: 0}}}}, Sources: []Source{{Name: "arg", Value: "S3cret"}}})
	require.True(t, ok)
	payload, err := json.Marshal(struct {
		E any
		S any
	}{evidence, sources})
	require.NoError(t, err)
	require.NotContains(t, string(payload), "S3cret")
	require.Contains(t, string(payload), "mysql")
	input := Command{Words: []Word{{Text: "sh", Parts: []Part{{Start: 0, End: 2, Source: 0}}}, {Text: "-c"}}, Sources: []Source{{Name: "command", Value: "sh"}}}
	built, source, ok := BuildCommand(input)
	require.True(t, ok)
	require.Equal(t, "sh", source[0].Value)
	require.Equal(t, "sh", built.ValueParts[0].Value)
	require.NotNil(t, built.ValueParts[0].SourceIndex)
	require.Equal(t, 0, *built.ValueParts[0].SourceIndex)
}
