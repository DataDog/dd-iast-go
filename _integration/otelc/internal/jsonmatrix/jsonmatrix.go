// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package jsonmatrix reads the golden file of the JSON coverage matrix, and makes the table that the
// documentation shows.
//
// The golden file is a text file. Each line is empty, a comment (it starts with "#"), or an entry of 5 fields
// separated by " | ":
//
//	<mode> | <pattern> | <column> | <result> | <reason>
//
// <mode> is a Go minor version and a version of the encoding/json implementation (for example "go1.27/v2").
// <pattern> and <column> are names from [Patterns] and [Columns]. <result> is "detected" or "safe miss".
// <reason> says in one line why the cell has this result. Each mode of the file has one entry for each cell.
package jsonmatrix

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

//go:generate go test -count=1 -run ^TestTableIsUpToDate$ -update-table .

// Result is the result of one cell of the matrix.
type Result string

const (
	// Detected means that the report has the finding, with the decoded value as its only tainted part, for each
	// document of the test.
	Detected Result = "detected"
	// SafeMiss means that, for one document of the test or more, the report has no finding, or a finding with
	// only a part of the value.
	SafeMiss Result = "safe miss"
)

// Axis is a row or a column of the matrix.
type Axis struct {
	// Name is the name in the golden file.
	Name string
	// Label is the Markdown text in the table.
	Label string
}

// Patterns are the rows of the matrix: the ways for a handler to decode the JSON body of a request.
var Patterns = []Axis{
	{"decoder", "`json.NewDecoder(r.Body).Decode`"},
	{"read-all", "`io.ReadAll` + `json.Unmarshal`"},
	{"max-bytes-reader", "`http.MaxBytesReader`"},
	{"bufio-reader", "`bufio.NewReader`"},
	{"tee-reader", "`io.TeeReader`"},
	{"multi-reader", "`io.MultiReader`"},
	{"gzip-reader", "`gzip.NewReader`"},
	{"reused-decoder", "One decoder for several documents"},
}

// Columns are the columns of the matrix: the server and the function that decodes.
var Columns = []Axis{
	{"net/http", "`net/http` `ServeMux` with the dd-trace-go integration"},
	{"chi", "chi router with only the chi middleware"},
	{"render", "`render.DecodeJSON` of `github.com/go-chi/render`"},
}

var (
	modeFormat = regexp.MustCompile(`^go1\.[0-9]+/v[12]$`)
	goMinor    = regexp.MustCompile(`go1\.[0-9]+`)
)

// Mode returns the mode of a test binary: the Go minor version of goVersion (the result of runtime.Version) and
// the version of the encoding/json implementation.
func Mode(goVersion string, jsonV2 bool) (string, error) {
	minor := goMinor.FindString(goVersion)
	if minor == "" {
		return "", fmt.Errorf("no Go minor version in %q", goVersion)
	}
	if jsonV2 {
		return minor + "/v2", nil
	}
	return minor + "/v1", nil
}

// Entry is one line of the golden file.
type Entry struct {
	Mode, Pattern, Column string
	Result                Result
	Reason                string
}

// Baseline is the content of the golden file.
type Baseline struct {
	// Header holds the comment lines at the start of the file.
	Header  []string
	Entries []Entry
}

const separator = " | "

// NoReason starts the reason that [Baseline.Update] writes for a result that changed. [Parse] rejects it.
const NoReason = "TODO: write the reason of this result"

// Measure is the result that a test run gives for one cell.
type Measure struct {
	Result Result
	// Details says what the test saw. It helps the person who writes the reason.
	Details string
}

// Parse reads a golden file. It returns an error for a line that does not follow the format, for an entry with
// no reason, and for a mode that does not have exactly one entry for each cell.
func Parse(data []byte) (*Baseline, error) {
	baseline, err := Read(data)
	if err != nil {
		return nil, err
	}
	perMode := map[string]int{}
	for _, entry := range baseline.Entries {
		if entry.Reason == "" || strings.HasPrefix(entry.Reason, NoReason) {
			return nil, fmt.Errorf("%s: the entry has no reason", strings.Join([]string{entry.Mode, entry.Pattern, entry.Column}, separator))
		}
		perMode[entry.Mode]++
	}
	for mode, count := range perMode {
		if want := len(Patterns) * len(Columns); count != want {
			return nil, fmt.Errorf("mode %s: %d entries, want %d", mode, count, want)
		}
	}
	return baseline, nil
}

// Read reads a golden file as [Parse] does, but it accepts an entry with no reason and a mode with missing
// cells: the file can be one that [Baseline.Update] wrote.
func Read(data []byte) (*Baseline, error) {
	baseline := &Baseline{}
	seen := map[[3]string]bool{}
	for index, line := range strings.Split(string(data), "\n") {
		number := index + 1
		switch {
		case strings.TrimSpace(line) == "":
			continue
		case strings.HasPrefix(line, "#"):
			if len(baseline.Entries) == 0 {
				baseline.Header = append(baseline.Header, line)
			}
			continue
		}
		fields := strings.SplitN(line, separator, 5)
		if len(fields) != 5 {
			return nil, fmt.Errorf("line %d: %d fields, want 5", number, len(fields))
		}
		entry := Entry{Mode: fields[0], Pattern: fields[1], Column: fields[2], Result: Result(fields[3]), Reason: strings.TrimSpace(fields[4])}
		switch {
		case !modeFormat.MatchString(entry.Mode):
			return nil, fmt.Errorf("line %d: unknown mode %q", number, entry.Mode)
		case !has(Patterns, entry.Pattern):
			return nil, fmt.Errorf("line %d: unknown pattern %q", number, entry.Pattern)
		case !has(Columns, entry.Column):
			return nil, fmt.Errorf("line %d: unknown column %q", number, entry.Column)
		case entry.Result != Detected && entry.Result != SafeMiss:
			return nil, fmt.Errorf("line %d: unknown result %q", number, entry.Result)
		}
		key := [3]string{entry.Mode, entry.Pattern, entry.Column}
		if seen[key] {
			return nil, fmt.Errorf("line %d: a second entry for %s", number, strings.Join(key[:], separator))
		}
		seen[key] = true
		baseline.Entries = append(baseline.Entries, entry)
	}
	return baseline, nil
}

func has(axes []Axis, name string) bool {
	for _, axis := range axes {
		if axis.Name == name {
			return true
		}
	}
	return false
}

// Modes returns the modes of the file, in the order of their first entry.
func (b *Baseline) Modes() []string {
	var modes []string
	for _, entry := range b.Entries {
		if !slices.Contains(modes, entry.Mode) {
			modes = append(modes, entry.Mode)
		}
	}
	return modes
}

// Lookup returns the entry of a cell.
func (b *Baseline) Lookup(mode, pattern, column string) (Entry, bool) {
	for _, entry := range b.Entries {
		if entry.Mode == mode && entry.Pattern == pattern && entry.Column == column {
			return entry, true
		}
	}
	return Entry{}, false
}

// Update returns the file content with the given results for one mode. results has a key for each cell: the
// names of its pattern and of its column. An entry keeps its reason only when its result does not change: the
// other entries get [NoReason], until a person writes their reason.
func (b *Baseline) Update(mode string, results map[[2]string]Measure) []byte {
	var out bytes.Buffer
	for _, line := range b.Header {
		out.WriteString(line + "\n")
	}
	write := func(entry Entry) {
		out.WriteString(strings.Join([]string{entry.Mode, entry.Pattern, entry.Column, string(entry.Result), entry.Reason}, separator) + "\n")
	}
	modes := b.Modes()
	if !slices.Contains(modes, mode) {
		modes = append(modes, mode)
	}
	for _, current := range modes {
		out.WriteString("\n")
		for _, pattern := range Patterns {
			for _, column := range Columns {
				entry, _ := b.Lookup(current, pattern.Name, column.Name)
				if current == mode {
					measure := results[[2]string{pattern.Name, column.Name}]
					if measure.Result != entry.Result {
						entry = Entry{Result: measure.Result, Reason: NoReason + " (" + measure.Details + ")"}
					}
					entry.Mode, entry.Pattern, entry.Column = mode, pattern.Name, column.Name
				}
				write(entry)
			}
		}
	}
	return out.Bytes()
}

func modeTitle(mode string) string {
	minor, version, _ := strings.Cut(mode, "/")
	return fmt.Sprintf("Go %s with `encoding/json` %s", strings.TrimPrefix(minor, "go"), version)
}

// Table returns the Markdown document that shows the baseline.
func (b *Baseline) Table() []byte {
	var out bytes.Buffer
	out.WriteString(`<!-- Code generated from _integration/otelc/testdata/json-coverage-matrix.golden. DO NOT EDIT. -->
<!-- To make this file again: go -C _integration/otelc generate ./internal/jsonmatrix -->

# JSON coverage matrix

This baseline measures the taint tracking of a JSON request body with the runtime hooks, the request body
source, the ` + "`io.ReadAll`" + ` wrapper, the wrappers of ` + "`bufio.Reader`, `bytes.Reader` and `strings.Reader`" + `, and the
wrappers of ` + "`encoding/json`" + ` v1: no wrapper exists yet for ` + "`encoding/json`" + ` v2. Each scenario builds its SQL query
with plain concatenation.

Each handler decodes the body into a struct, and sends one string field to ` + "`database/sql`" + `. Each cell is
measured with 3 documents: a small one (less than 64 bytes), and 2 documents of about 6 KiB, with the field at
the start and at the end.

- **detected**: for each of the 3 documents, the report has the SQL injection finding, and its only tainted part
  is the decoded value, with the body of the same request as its source.
- **safe miss**: for 1 document or more, the report has no finding, or its finding has only a part of the value.

A finding on a value that is not tainted, or a report with data of another request, is not a possible result:
the test ` + "`TestJSONCoverageMatrix`" + ` fails.
`)
	var reasons []string
	number := func(reason string) int {
		for index, known := range reasons {
			if known == reason {
				return index + 1
			}
		}
		reasons = append(reasons, reason)
		return len(reasons)
	}
	for _, mode := range b.Modes() {
		fmt.Fprintf(&out, "\n## %s\n\n| Decoding pattern |", modeTitle(mode))
		for _, column := range Columns {
			fmt.Fprintf(&out, " %s |", column.Label)
		}
		out.WriteString("\n|---|" + strings.Repeat("---|", len(Columns)) + "\n")
		for _, pattern := range Patterns {
			fmt.Fprintf(&out, "| %s |", pattern.Label)
			for _, column := range Columns {
				entry, _ := b.Lookup(mode, pattern.Name, column.Name)
				fmt.Fprintf(&out, " %s (%d) |", entry.Result, number(entry.Reason))
			}
			out.WriteString("\n")
		}
	}
	out.WriteString("\n## Reasons\n\nThe number in a cell is the number of its reason.\n\n")
	for index, reason := range reasons {
		fmt.Fprintf(&out, "%d. %s\n", index+1, reason)
	}
	return out.Bytes()
}
