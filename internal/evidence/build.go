// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package evidence

import (
	"math"
	"strings"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/evidence/cmdredact"
	"github.com/DataDog/dd-iast-go/internal/evidence/sqlscan"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/truncation"
)

const maxEvidenceWork = 64 << 10

func BuildSQL(input SQL) (*model.Evidence, []model.Source, bool) {
	forceRedaction := len(input.Query) > maxEvidenceWork
	if !boundedInputs(input.Parts, input.Sources, forceRedaction) {
		return nil, nil, false
	}
	parts, ok := validateParts(len(input.Query), input.Parts, len(input.Sources))
	if !ok {
		return nil, nil, false
	}
	var sensitive []sqlscan.Interval
	if forceRedaction {
		sensitive = []sqlscan.Interval{{Start: 0, End: len(input.Query)}}
	} else if config.RedactionEnabled {
		ranges := make([]sqlscan.Interval, len(parts))
		for i, part := range parts {
			ranges[i] = sqlscan.Interval{Start: part.Start, End: part.End}
		}
		sensitive, ok = sqlscan.SensitiveIntervals(input.Query, ranges)
		if !ok {
			sensitive = []sqlscan.Interval{{Start: 0, End: len(input.Query)}}
		}
	}
	result, sources, ok := build(input.Query, len(input.Query), parts, input.Sources, sensitive)
	if ok {
		for i := range result.ValueParts {
			result.ValueParts[i].Value = strings.Clone(result.ValueParts[i].Value)
		}
	}
	return result, sources, ok
}

func BuildCommand(input Command) (*model.Evidence, []model.Source, bool) {
	if len(input.Words) == 0 || len(input.Words) > maxEvidenceWork || len(input.Sources) > maxEvidenceWork {
		return nil, nil, false
	}
	textLen := 0
	partCount := 0
	for i, word := range input.Words {
		if i > 0 {
			if textLen == math.MaxInt {
				return nil, nil, false
			}
			textLen++
		}
		if len(word.Text) > math.MaxInt-textLen || len(word.Parts) > maxEvidenceWork-partCount {
			return nil, nil, false
		}
		textLen += len(word.Text)
		partCount += len(word.Parts)
	}
	forceRedaction := textLen > maxEvidenceWork
	words := make([]string, 0, len(input.Words))
	var text strings.Builder
	var parts []Part
	var intervals []sqlscan.Interval
	offset := 0
	for i, word := range input.Words {
		if i > 0 {
			offset++
			if !forceRedaction {
				text.WriteByte(' ')
			}
		}
		wordParts, ok := validateParts(len(word.Text), word.Parts, len(input.Sources))
		if !ok {
			return nil, nil, false
		}
		for _, part := range wordParts {
			part.Start += offset
			part.End += offset
			parts = append(parts, part)
		}
		if !forceRedaction {
			text.WriteString(word.Text)
			words = append(words, word.Text)
		}
		offset += len(word.Text)
	}
	if !boundedInputs(parts, input.Sources, forceRedaction) {
		return nil, nil, false
	}
	parts, ok := validateParts(textLen, parts, len(input.Sources))
	if !ok {
		return nil, nil, false
	}
	if forceRedaction {
		intervals = []sqlscan.Interval{{Start: 0, End: textLen}}
	} else if config.RedactionEnabled {
		redacted := cmdredact.Sensitive(words, config.RedactionValuePattern)
		pos := 0
		for i, word := range words {
			if redacted[i] || input.Words[i].Redact {
				intervals = append(intervals, sqlscan.Interval{Start: pos, End: pos + len(word)})
			}
			pos += len(word) + 1
		}
	}
	return build(text.String(), textLen, parts, input.Sources, intervals)
}

func boundedInputs(parts []Part, sources []Source, forceRedaction bool) bool {
	if len(parts) > maxEvidenceWork || len(sources) > maxEvidenceWork {
		return false
	}
	remaining := maxEvidenceWork
	if !forceRedaction {
		for _, source := range sources {
			if len(source.Name) > remaining {
				return false
			}
			remaining -= len(source.Name)
			if len(source.Value) > remaining {
				return false
			}
			remaining -= len(source.Value)
		}
	}
	for _, part := range parts {
		if len(part.SecureMarks) > remaining {
			return false
		}
		remaining -= len(part.SecureMarks)
	}
	return true
}

func validateParts(textLen int, input []Part, sourceCount int) ([]Part, bool) {
	parts := append([]Part(nil), input...)
	previous := 0
	var count uint64
	for i := range parts {
		part := &parts[i]
		if part.Start < previous || part.Start < 0 || part.End > textLen || part.Start >= part.End || part.Source < Foreign || part.Source >= sourceCount {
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

// mergeSensitive uses the bounded text size instead of sorting dialect intervals.
func mergeSensitive(textLen int, intervals []sqlscan.Interval) []sqlscan.Interval {
	if len(intervals) == 0 || textLen == 0 {
		return nil
	}
	if textLen > maxEvidenceWork {
		return []sqlscan.Interval{{Start: 0, End: textLen}}
	}
	delta := make([]int, textLen+1)
	for _, interval := range intervals {
		if interval.Start < interval.End {
			delta[interval.Start]++
			delta[interval.End]--
		}
	}
	var merged []sqlscan.Interval
	depth, start := 0, 0
	for i, change := range delta {
		old := depth
		depth += change
		if old == 0 && depth > 0 {
			start = i
		} else if old > 0 && depth == 0 {
			merged = append(merged, sqlscan.Interval{Start: start, End: i})
		}
	}
	return merged
}

func build(text string, textLen int, parts []Part, sources []Source, sensitive []sqlscan.Interval) (*model.Evidence, []model.Source, bool) {
	sensitive = mergeSensitive(textLen, sensitive)
	sourceSensitive := make([]bool, len(sources))
	sourceRedacted := make([]bool, len(sources))
	for i, source := range sources {
		if textLen > maxEvidenceWork {
			sourceSensitive[i] = true
		} else if config.RedactionEnabled {
			sourceSensitive[i] = source.Sensitive || (config.RedactionNamePattern != nil && config.RedactionNamePattern.MatchString(source.Name)) || (config.RedactionValuePattern != nil && config.RedactionValuePattern.MatchString(source.Value))
		}
	}
	type piece struct {
		start, end, source int
		redacted           bool
		part               *Part
	}
	var pieces []piece
	partIndex, sensitiveIndex := 0, 0
	for start := 0; start < textLen; {
		for partIndex < len(parts) && parts[partIndex].End <= start {
			partIndex++
		}
		for sensitiveIndex < len(sensitive) && sensitive[sensitiveIndex].End <= start {
			sensitiveIndex++
		}
		p := piece{start: start, end: textLen, source: Foreign}
		if partIndex < len(parts) {
			part := &parts[partIndex]
			if start < part.Start {
				p.end = min(p.end, part.Start)
			} else {
				p.end = min(p.end, part.End)
				p.part, p.source = part, part.Source
				p.redacted = p.source == Foreign || (config.RedactionEnabled && (part.Sensitive || sourceSensitive[p.source]))
			}
		}
		if sensitiveIndex < len(sensitive) {
			interval := sensitive[sensitiveIndex]
			if start < interval.Start {
				p.end = min(p.end, interval.Start)
			} else {
				p.end = min(p.end, interval.End)
				p.redacted = true
			}
		}
		if p.part != nil && p.source >= 0 && p.redacted {
			sourceRedacted[p.source] = true
		}
		if len(pieces) == maxEvidenceWork {
			return nil, nil, false
		}
		pieces = append(pieces, p)
		start = p.end
	}
	indexes := make([]int, len(sources))
	for i := range indexes {
		indexes[i] = -1
	}
	var outputSources []model.Source
	var outputParts []model.ValuePart
	remaining := maxEvidenceWork
	maskLimit, sourceMaskLimit := maxEvidenceWork, maxEvidenceWork
	if textLen > maxEvidenceWork {
		if len(pieces) > 0 {
			maskLimit /= len(pieces)
		}
		if len(sources) > 0 {
			sourceMaskLimit /= 2 * len(sources)
		}
	}
	for _, p := range pieces {
		length := p.end - p.start
		boundedLength := min(length, maskLimit)
		marks := 0
		if p.part != nil {
			marks = len(p.part.SecureMarks)
		}
		outputLength := boundedLength
		if p.redacted {
			outputLength = maskLength(boundedLength, config.TruncationMaxValue)
		}
		if outputLength > remaining || marks > remaining-outputLength {
			return nil, nil, false
		}
		remaining -= outputLength + marks
		var value string
		if !p.redacted {
			value = text[p.start:p.end]
		}
		var output model.ValuePart
		if p.part != nil && p.source >= 0 {
			if indexes[p.source] < 0 {
				s := sources[p.source]
				indexes[p.source] = len(outputSources)
				if sourceSensitive[p.source] || sourceRedacted[p.source] {
					name := s.Name
					if sourceSensitive[p.source] {
						name, _ = truncation.String(mask(min(len(name), sourceMaskLimit)), config.TruncationMaxValue)
					}
					source := model.NewSourceRedactedString(s.Origin, name, mask(min(len(s.Value), sourceMaskLimit)))
					if len(s.Value) > sourceMaskLimit || s.Truncated != 0 {
						source.Truncated = model.TruncatedSideRight
					}
					outputSources = append(outputSources, source)
				} else {
					source := model.NewSourceString(s.Origin, s.Name, s.Value)
					if s.Truncated != 0 {
						source.Truncated = s.Truncated
					}
					outputSources = append(outputSources, source)
				}
			}
			if p.redacted {
				output = model.NewValuePartTaintedRedactedString(mask(boundedLength), indexes[p.source], p.part.SecureMarks)
			} else {
				output = model.NewValuePartTaintedString(value, indexes[p.source], p.part.SecureMarks)
			}
		} else if p.redacted {
			output = model.NewValuePartRedactedString(mask(boundedLength))
			if p.part != nil {
				output.SecureMarks = p.part.SecureMarks
			}
		} else {
			output = model.NewValuePartString(value)
		}
		if length > boundedLength {
			output.Truncated = model.TruncatedSideRight
		}
		outputParts = append(outputParts, output)
	}
	return model.NewEvidenceTaintedValue(outputParts), outputSources, true
}
