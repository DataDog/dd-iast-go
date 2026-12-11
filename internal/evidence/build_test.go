// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package evidence

import (
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/evidence/sqlscan"
	"github.com/DataDog/dd-iast-go/internal/model"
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

func TestSensitiveIntervalUnion(t *testing.T) {
	intervals := []sqlscan.Interval{{Start: 7, End: 9}, {Start: 1, End: 4}, {Start: 3, End: 7}, {Start: 2, End: 2}, {Start: 10, End: 12}}
	require.Equal(t, []sqlscan.Interval{{Start: 1, End: 9}, {Start: 10, End: 12}}, mergeSensitive(12, intervals))
}

func TestEvidenceWorkBudget(t *testing.T) {
	testSettings(t)
	for _, enabled := range []bool{true, false} {
		config.RedactionEnabled = enabled
		secret := "hiddenmarker"
		query := strings.Repeat("x", maxEvidenceWork) + secret
		part := Part{Start: maxEvidenceWork, End: len(query), Source: 0}
		source := Source{Name: "field", Value: secret}
		for _, build := range []func() (*model.Evidence, []model.Source, bool){
			func() (*model.Evidence, []model.Source, bool) {
				return BuildSQL(SQL{Query: query, Parts: []Part{part}, Sources: []Source{source}})
			},
			func() (*model.Evidence, []model.Source, bool) {
				return BuildCommand(Command{Words: []Word{{Text: query, Parts: []Part{part}}}, Sources: []Source{source}})
			},
		} {
			event, sources, ok := build()
			require.True(t, ok)
			require.Len(t, sources, 1)
			require.True(t, sources[0].Redacted)
			for _, valuePart := range event.ValueParts {
				require.True(t, valuePart.Redacted)
				require.Empty(t, valuePart.Value)
			}
			require.NotNil(t, event.ValueParts[len(event.ValueParts)-1].SourceIndex)
			encoded, err := json.Marshal(struct {
				E any
				S any
			}{event, sources})
			require.NoError(t, err)
			require.NotContains(t, string(encoded), secret)
		}
	}
	config.RedactionEnabled = false
	exact, _, ok := BuildSQL(SQL{Query: strings.Repeat("x", maxEvidenceWork)})
	require.True(t, ok)
	require.False(t, exact.ValueParts[0].Redacted)
	previousLimit := config.TruncationMaxValue
	t.Cleanup(func() { config.TruncationMaxValue = previousLimit })
	config.TruncationMaxValue = math.MaxUint64
	oversized := strings.Repeat("x", maxEvidenceWork) + "z"
	result, _, ok := BuildSQL(SQL{Query: oversized, Parts: []Part{{Start: maxEvidenceWork, End: len(oversized), Source: 0}}, Sources: []Source{{Value: "z"}}})
	require.True(t, ok)
	require.Equal(t, model.TruncatedSideRight, result.ValueParts[0].Truncated)
	require.LessOrEqual(t, len(result.ValueParts[0].Pattern)+len(result.ValueParts[1].Pattern), maxEvidenceWork)
	largeSource := Source{Name: oversized, Value: oversized}
	result, sources, ok := BuildSQL(SQL{Query: oversized, Parts: []Part{{Start: 0, End: len(oversized), Source: 0}}, Sources: []Source{largeSource}})
	require.True(t, ok)
	require.True(t, result.ValueParts[0].Redacted)
	require.True(t, sources[0].Redacted)
	require.Equal(t, model.TruncatedSideRight, sources[0].Truncated)
	require.LessOrEqual(t, len(sources[0].Pattern)+len(sources[0].Name), maxEvidenceWork)
	_, _, ok = BuildSQL(SQL{Query: "x", Sources: make([]Source, maxEvidenceWork+1)})
	require.False(t, ok)
	_, _, ok = BuildCommand(Command{Words: make([]Word, maxEvidenceWork+1)})
	require.False(t, ok)
}

func BenchmarkSensitiveIntervalUnion(b *testing.B) {
	for _, size := range []int{1024, 4096, 16384, maxEvidenceWork} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			intervals := make([]sqlscan.Interval, size)
			for i := range intervals {
				intervals[i] = sqlscan.Interval{Start: 0, End: i + 1}
			}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				_ = mergeSensitive(size, intervals)
			}
		})
	}
}

func BenchmarkEvidenceWalk(b *testing.B) {
	for _, size := range []int{1024, 4096, 16384} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			text := strings.Repeat("xy", size)
			parts := make([]Part, size)
			intervals := make([]sqlscan.Interval, size)
			for i := range parts {
				parts[i] = Part{Start: 2 * i, End: 2*i + 1, Source: Foreign}
				intervals[i] = sqlscan.Interval{Start: 2*i + 1, End: 2*i + 2}
			}
			b.SetBytes(int64(len(text)))
			b.ReportAllocs()
			for b.Loop() {
				_, _, ok := build(text, len(text), parts, nil, intervals)
				if !ok {
					b.Fatal("evidence exceeded work budget")
				}
			}
		})
	}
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

func TestCommandWordRedactFlag(t *testing.T) {
	testSettings(t)
	text := func(e *model.Evidence) string {
		payload, err := json.Marshal(e)
		require.NoError(t, err)
		return string(payload)
	}
	command := func(redact bool) Command {
		return Command{
			// The word after "sudo" is the command that runs: the redaction of
			// command arguments keeps it.
			Words:   []Word{{Text: "sudo"}, {Text: "argv0", Parts: []Part{{Start: 0, End: 5, Source: 0}}, Redact: redact}},
			Sources: []Source{{Name: "arg", Value: "argv0"}},
		}
	}

	kept, _, ok := BuildCommand(command(false))
	require.True(t, ok)
	require.Contains(t, text(kept), "argv0")

	masked, sources, ok := BuildCommand(command(true))
	require.True(t, ok)
	require.NotContains(t, text(masked), "argv0")
	require.Contains(t, text(masked), "sudo")
	require.True(t, sources[0].Redacted)

	config.RedactionEnabled = false
	plain, _, ok := BuildCommand(command(true))
	require.True(t, ok)
	require.Contains(t, text(plain), "argv0")
}
