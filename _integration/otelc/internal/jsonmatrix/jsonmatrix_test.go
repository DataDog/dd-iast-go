// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package jsonmatrix

import (
	"bytes"
	"flag"
	"os"
	"strings"
	"testing"
)

var updateTable = flag.Bool("update-table", false, "write the table of the JSON coverage matrix from its golden file")

const (
	goldenPath = "../../testdata/json-coverage-matrix.golden"
	tablePath  = "../../../../_docs/json-coverage-matrix.md"
)

func TestTableIsUpToDate(t *testing.T) {
	data, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := Parse(data)
	if err != nil {
		t.Fatalf("%s: %v", goldenPath, err)
	}
	want := baseline.Table()
	if *updateTable {
		if err := os.WriteFile(tablePath, want, 0o644); err != nil { //nolint:gosec // The table is a public document of the repository.
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(tablePath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, want) {
		return
	}
	gotLines, wantLines := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
	for index := 0; index < len(gotLines) || index < len(wantLines); index++ {
		var gotLine, wantLine string
		if index < len(gotLines) {
			gotLine = gotLines[index]
		}
		if index < len(wantLines) {
			wantLine = wantLines[index]
		}
		if gotLine != wantLine {
			t.Fatalf("%s is not the table of %s. Run \"go generate ./internal/jsonmatrix\" in _integration/otelc.\nFirst difference, line %d:\n  file:   %s\n  golden: %s",
				tablePath, goldenPath, index+1, gotLine, wantLine)
		}
	}
}

func cells(mode string, result Result, reason string) string {
	var lines strings.Builder
	for _, pattern := range Patterns {
		for _, column := range Columns {
			lines.WriteString(strings.Join([]string{mode, pattern.Name, column.Name, string(result), reason}, separator) + "\n")
		}
	}
	return lines.String()
}

func TestParseRejectsWrongFiles(t *testing.T) {
	full := cells("go1.27/v2", Detected, "a reason")
	first := "go1.27/v2 | decoder | net/http | detected | a reason\n"
	if _, err := Parse([]byte("# comment\n\n" + full)); err != nil {
		t.Fatalf("a correct file: %v", err)
	}
	for name, content := range map[string]string{
		"a false positive as a result": strings.Replace(full, first, "go1.27/v2 | decoder | net/http | false positive | a reason\n", 1),
		"no reason":                    strings.Replace(full, first, "go1.27/v2 | decoder | net/http | detected | \n", 1),
		"the reason of an update":      strings.Replace(full, first, "go1.27/v2 | decoder | net/http | detected | "+NoReason+" (details)\n", 1),
		"a missing cell":               strings.Replace(full, first, "", 1),
		"a cell with 2 entries":        full + first,
		"an unknown pattern":           strings.Replace(full, first, "go1.27/v2 | other | net/http | detected | a reason\n", 1),
		"an unknown column":            strings.Replace(full, first, "go1.27/v2 | decoder | other | detected | a reason\n", 1),
		"an unknown mode":              strings.Replace(full, first, "tip | decoder | net/http | detected | a reason\n", 1),
		"4 fields":                     full + "go1.27/v2 | decoder | net/http | detected\n",
	} {
		if _, err := Parse([]byte(content)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestUpdateKeepsOnlyTheReasonsOfEqualResults(t *testing.T) {
	baseline, err := Parse([]byte("# comment\n" + cells("go1.26/v1", SafeMiss, "old reason")))
	if err != nil {
		t.Fatal(err)
	}
	results := map[[2]string]Measure{}
	for _, pattern := range Patterns {
		for _, column := range Columns {
			results[[2]string{pattern.Name, column.Name}] = Measure{Result: SafeMiss, Details: "details"}
		}
	}
	results[[2]string{"decoder", "chi"}] = Measure{Result: Detected, Details: "details"}
	updated := string(baseline.Update("go1.26/v1", results))
	if !strings.Contains(updated, "go1.26/v1 | decoder | chi | detected | "+NoReason+" (details)\n") || !strings.Contains(updated, "go1.26/v1 | decoder | net/http | safe miss | old reason\n") {
		t.Errorf("updated file:\n%s", updated)
	}
	if _, err := Parse([]byte(updated)); err == nil {
		t.Error("the updated file has an entry with no reason, and Parse accepts it")
	}
	// A new mode gets all its entries, with no reason.
	added := string(baseline.Update("go1.27/v2", results))
	if !strings.Contains(added, "go1.26/v1 | decoder | chi | safe miss | old reason\n") || !strings.Contains(added, "go1.27/v2 | gzip-reader | render | safe miss | "+NoReason+" (details)\n") {
		t.Errorf("file with a new mode:\n%s", added)
	}
}

func TestMode(t *testing.T) {
	for version, want := range map[string]string{"go1.26.12": "go1.26/v1", "go1.27.5 X:nojsonv2": "go1.27/v1", "devel go1.28-abcdef": "go1.28/v1"} {
		if got, err := Mode(version, false); err != nil || got != want {
			t.Errorf("Mode(%q) = %q, %v, want %q", version, got, err, want)
		}
	}
	if got, err := Mode("go1.27.5", true); err != nil || got != "go1.27/v2" {
		t.Errorf("Mode with JSON v2 = %q, %v", got, err)
	}
	if _, err := Mode("unknown", false); err == nil {
		t.Error("a version with no Go minor version gives no error")
	}
}
