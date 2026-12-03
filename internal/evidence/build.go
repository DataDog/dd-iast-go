// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package evidence

import (
	"sort"
	"strings"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/evidence/cmdredact"
	"github.com/DataDog/dd-iast-go/internal/evidence/sqlscan"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/truncation"
)

func BuildSQL(input SQL) (*model.Evidence, []model.Source, bool) {
	parts, ok := validateParts(input.Query, input.Parts, len(input.Sources))
	if !ok {
		return nil, nil, false
	}
	var sensitive []sqlscan.Interval
	if config.RedactionEnabled {
		ranges := make([]sqlscan.Interval, len(parts))
		for i, part := range parts {
			ranges[i] = sqlscan.Interval{Start: part.Start, End: part.End}
		}
		sensitive, ok = sqlscan.SensitiveIntervals(input.Query, ranges)
		if !ok {
			sensitive = []sqlscan.Interval{{Start: 0, End: len(input.Query)}}
		}
	}
	return build(input.Query, parts, input.Sources, sensitive)
}

func BuildCommand(input Command) (*model.Evidence, []model.Source, bool) {
	if len(input.Words) == 0 {
		return nil, nil, false
	}
	words := make([]string, len(input.Words))
	var text strings.Builder
	var parts []Part
	var intervals []sqlscan.Interval
	for i, word := range input.Words {
		if i != 0 {
			text.WriteByte(' ')
		}
		offset := text.Len()
		wordParts, ok := validateParts(word.Text, word.Parts, len(input.Sources))
		if !ok {
			return nil, nil, false
		}
		for _, part := range wordParts {
			part.Start += offset
			part.End += offset
			parts = append(parts, part)
		}
		text.WriteString(word.Text)
		words[i] = word.Text
	}
	// The range limit applies across the whole command, not separately per word.
	parts, ok := validateParts(text.String(), parts, len(input.Sources))
	if !ok {
		return nil, nil, false
	}
	if config.RedactionEnabled {
		redacted := cmdredact.Sensitive(words, config.RedactionValuePattern)
		pos := 0
		for i, word := range words {
			if redacted[i] {
				intervals = append(intervals, sqlscan.Interval{Start: pos, End: pos + len(word)})
			}
			pos += len(word) + 1
		}
	}
	return build(text.String(), parts, input.Sources, intervals)
}

func validateParts(text string, input []Part, sourceCount int) ([]Part, bool) {
	parts := append([]Part(nil), input...)
	previous := 0
	var count uint64
	for i := range parts {
		part := &parts[i]
		if part.Start < previous || part.Start < 0 || part.End > len(text) || part.Start >= part.End || part.Source < Foreign || part.Source >= sourceCount {
			return nil, false
		}
		previous = part.End
		if part.Source >= 0 {
			if count >= config.MaxRangeCount {
				part.Source = Foreign
			} else {
				count++
			}
		}
	}
	return parts, true
}

func build(text string, parts []Part, sources []Source, sensitive []sqlscan.Interval) (*model.Evidence, []model.Source, bool) {
	boundaries := []int{0, len(text)}
	for _, part := range parts {
		boundaries = append(boundaries, part.Start, part.End)
	}
	for _, interval := range sensitive {
		boundaries = append(boundaries, interval.Start, interval.End)
	}
	sort.Ints(boundaries)
	sourceSensitive := make([]bool, len(sources))
	sourceRedacted := make([]bool, len(sources))
	for i, source := range sources {
		if config.RedactionEnabled {
			sourceSensitive[i] = source.Sensitive || (config.RedactionNamePattern != nil && config.RedactionNamePattern.MatchString(source.Name)) || (config.RedactionValuePattern != nil && config.RedactionValuePattern.MatchString(source.Value))
		}
	}
	type piece struct {
		start, end, source int
		redacted           bool
		part               *Part
	}
	pieces := make([]piece, 0, len(boundaries))
	partIndex := 0
	for i := 1; i < len(boundaries); i++ {
		start, end := boundaries[i-1], boundaries[i]
		if start == end {
			continue
		}
		for partIndex < len(parts) && parts[partIndex].End <= start {
			partIndex++
		}
		p := piece{start: start, end: end, source: Foreign}
		if partIndex < len(parts) && parts[partIndex].Start <= start && end <= parts[partIndex].End {
			p.part = &parts[partIndex]
			p.source = p.part.Source
			p.redacted = p.source == Foreign || (config.RedactionEnabled && (p.part.Sensitive || sourceSensitive[p.source]))
		}
		if config.RedactionEnabled {
			for _, interval := range sensitive {
				if interval.Start <= start && end <= interval.End {
					p.redacted = true
					break
				}
			}
		}
		if p.part != nil && p.source >= 0 && p.redacted {
			sourceRedacted[p.source] = true
		}
		pieces = append(pieces, p)
	}
	indexes := make([]int, len(sources))
	for i := range indexes {
		indexes[i] = -1
	}
	var outputSources []model.Source
	var outputParts []model.ValuePart
	for _, p := range pieces {
		value := text[p.start:p.end]
		var output model.ValuePart
		if p.part != nil && p.source >= 0 {
			if indexes[p.source] < 0 {
				s := sources[p.source]
				indexes[p.source] = len(outputSources)
				if sourceSensitive[p.source] || sourceRedacted[p.source] {
					name := s.Name
					if sourceSensitive[p.source] {
						name, _ = truncation.String(mask(len(name)), config.TruncationMaxValue)
					}
					outputSources = append(outputSources, model.NewSourceRedactedString(s.Origin, name, mask(len(s.Value))))
				} else {
					outputSources = append(outputSources, model.NewSourceString(s.Origin, s.Name, s.Value))
				}
			}
			if p.redacted {
				output = model.NewValuePartTaintedRedactedString(mask(len(value)), indexes[p.source], p.part.SecureMarks)
			} else {
				output = model.NewValuePartTaintedString(value, indexes[p.source], p.part.SecureMarks)
			}
		} else if p.redacted {
			output = model.NewValuePartRedactedString(mask(len(value)))
			if p.part != nil {
				output.SecureMarks = p.part.SecureMarks
			}
		} else {
			output = model.NewValuePartString(value)
		}
		outputParts = append(outputParts, output)
	}
	return model.NewEvidenceTaintedValue(outputParts), outputSources, true
}
