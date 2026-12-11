// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package sqlscan identifies sensitive SQL text without choosing one dialect.
package sqlscan

import (
	"strings"

	"github.com/DataDog/go-sqllexer"
)

type Interval struct{ Start, End int }

type Scan struct {
	Sensitive  []Interval
	Delimiters []Interval
	Boundaries []bool
}

var dialects = []sqllexer.DBMSType{"", sqllexer.DBMSPostgres, sqllexer.DBMSMySQL, sqllexer.DBMSOracle, sqllexer.DBMSSQLServer, sqllexer.DBMSSnowflake}

func ScanDialect(query string, dialect sqllexer.DBMSType) (Scan, bool) {
	result := Scan{Boundaries: make([]bool, len(query)+1)}
	if strings.IndexByte(query, 0) >= 0 {
		return result, false
	}
	lexer := sqllexer.New(query, sqllexer.WithDBMS(dialect))
	for pos, count := 0, 0; pos < len(query); count++ {
		if count > len(query) {
			return result, false
		}
		result.Boundaries[pos] = true
		if dialect == sqllexer.DBMSOracle {
			if end, startBody, endBody, recognized, ok := oracleQuote(query, pos); recognized {
				if !ok {
					return result, false
				}
				result.Delimiters = append(result.Delimiters, Interval{pos, startBody}, Interval{endBody, end})
				result.Sensitive = append(result.Sensitive, Interval{startBody, endBody})
				pos = end
				lexer = sqllexer.New(query[pos:], sqllexer.WithDBMS(dialect))
				continue
			}
		}
		if (dialect == sqllexer.DBMSPostgres || dialect == sqllexer.DBMSSQLServer) && strings.HasPrefix(query[pos:], "/*") {
			end, ok := nestedComment(query, pos)
			if !ok {
				return result, false
			}
			result.Delimiters = append(result.Delimiters, Interval{pos, pos + 2}, Interval{end - 2, end})
			result.Sensitive = append(result.Sensitive, Interval{pos + 2, end - 2})
			pos = end
			lexer = sqllexer.New(query[pos:], sqllexer.WithDBMS(dialect))
			continue
		}
		token := lexer.Scan()
		value, kind := token.Value, token.Type
		if kind == sqllexer.ERROR || kind == sqllexer.EOF || len(value) == 0 || !strings.HasPrefix(query[pos:], value) {
			return result, false
		}
		restart := false
		if kind == sqllexer.IDENT || kind == sqllexer.FUNCTION || kind == sqllexer.KEYWORD || kind == sqllexer.COMMAND {
			for i := 0; i < len(value); i++ {
				if value[i] == '/' || value[i] == '"' || (value[i] == '#' && dialect == sqllexer.DBMSMySQL) {
					if i == 0 {
						return result, false
					}
					value = value[:i]
					restart = true
					break
				}
			}
		}
		end := pos + len(value)
		if kind == sqllexer.NUMBER && (value == "+0" || value == "-0") && end < len(query) && (query[end] == 'x' || query[end] == 'X') {
			i := end + 1
			for i < len(query) && (query[i] >= '0' && query[i] <= '9' || query[i] >= 'a' && query[i] <= 'f' || query[i] >= 'A' && query[i] <= 'F') {
				i++
			}
			if i > end+1 {
				end = i
				restart = true
			}
		}
		switch kind {
		case sqllexer.STRING, sqllexer.INCOMPLETE_STRING:
			bodyEnd := end
			result.Delimiters = append(result.Delimiters, Interval{pos, pos + 1})
			if kind == sqllexer.STRING && len(value) > 1 && value[len(value)-1] == value[0] {
				bodyEnd--
				result.Delimiters = append(result.Delimiters, Interval{bodyEnd, end})
			}
			result.Sensitive = append(result.Sensitive, Interval{pos + 1, bodyEnd})
		case sqllexer.NUMBER:
			result.Sensitive = append(result.Sensitive, Interval{pos, end})
		case sqllexer.COMMENT:
			marker := 2
			if value[0] == '#' {
				marker = 1
			}
			result.Delimiters = append(result.Delimiters, Interval{pos, pos + marker})
			result.Sensitive = append(result.Sensitive, Interval{pos + marker, end})
		case sqllexer.MULTILINE_COMMENT:
			if len(value) < 4 {
				return result, false
			}
			result.Delimiters = append(result.Delimiters, Interval{pos, pos + 2}, Interval{end - 2, end})
			result.Sensitive = append(result.Sensitive, Interval{pos + 2, end - 2})
		case sqllexer.DOLLAR_QUOTED_STRING, sqllexer.DOLLAR_QUOTED_FUNCTION:
			last := strings.IndexByte(value[1:], '$')
			if last < 0 {
				return result, false
			}
			tagLen := last + 2
			if len(value) < 2*tagLen {
				return result, false
			}
			result.Delimiters = append(result.Delimiters, Interval{pos, pos + tagLen}, Interval{end - tagLen, end})
			result.Sensitive = append(result.Sensitive, Interval{pos + tagLen, end - tagLen})
		case sqllexer.QUOTED_IDENT:
			// A lexer token can contain a sequence of quoted identifiers.
			for i := range value {
				if value[i] == '"' || value[i] == '`' {
					result.Delimiters = append(result.Delimiters, Interval{pos + i, pos + i + 1})
				}
			}
		}
		pos = end
		if restart {
			lexer = sqllexer.New(query[pos:], sqllexer.WithDBMS(dialect))
		}
	}
	if lexer.Scan().Type != sqllexer.EOF {
		return result, false
	}
	result.Boundaries[len(query)] = true
	return result, true
}

func oracleQuote(query string, pos int) (end, startBody, endBody int, recognized, ok bool) {
	i := pos
	if i < len(query) && (query[i] == 'n' || query[i] == 'N') {
		i++
	}
	if i+2 >= len(query) || (query[i] != 'q' && query[i] != 'Q') || query[i+1] != '\'' {
		return 0, 0, 0, false, false
	}
	delimiter := query[i+2]
	close := delimiter
	switch delimiter {
	case '[':
		close = ']'
	case '{':
		close = '}'
	case '(':
		close = ')'
	case '<':
		close = '>'
	}
	startBody = i + 3
	for j := startBody; j+1 < len(query); j++ {
		if query[j] == close && query[j+1] == '\'' {
			return j + 2, startBody, j, true, true
		}
	}
	return 0, 0, 0, true, false
}

func nestedComment(query string, pos int) (int, bool) {
	depth := 1
	for i := pos + 2; i+1 < len(query); {
		switch query[i : i+2] {
		case "/*":
			depth++
			i += 2
		case "*/":
			depth--
			i += 2
			if depth == 0 {
				return i, true
			}
		default:
			i++
		}
	}
	return 0, false
}

// SensitiveIntervals returns the union of the scans, or false to redact all text.
func SensitiveIntervals(query string, parts []Interval) ([]Interval, bool) {
	scans := make([]Scan, 0, len(dialects))
	var sensitive, delimiters []Interval
	for _, dialect := range dialects {
		scan, ok := ScanDialect(query, dialect)
		if !ok {
			return nil, false
		}
		scans = append(scans, scan)
		sensitive = append(sensitive, scan.Sensitive...)
		delimiters = append(delimiters, scan.Delimiters...)
	}
	for _, part := range parts {
		if part.Start < 0 || part.End > len(query) || part.Start > part.End {
			return nil, false
		}
		for i := part.Start; i <= part.End; i++ {
			for _, scan := range scans[1:] {
				if scan.Boundaries[i] != scans[0].Boundaries[i] {
					return nil, false
				}
			}
		}
	}
	covered := make([]bool, len(query))
	for _, interval := range append(sensitive, delimiters...) {
		for i := interval.Start; i < interval.End; i++ {
			covered[i] = true
		}
	}
	for i := range query {
		if covered[i] {
			continue
		}
		switch query[i] {
		case '\'', '"', '`', '\\', '#':
			return nil, false
		case '$':
			if i+1 >= len(query) || query[i+1] < '0' || query[i+1] > '9' {
				return nil, false
			}
		case '/', '*', '-':
			if i+1 < len(query) && (query[i:i+2] == "/*" || query[i:i+2] == "*/" || query[i:i+2] == "--") {
				return nil, false
			}
		}
	}
	return sensitive, true
}
