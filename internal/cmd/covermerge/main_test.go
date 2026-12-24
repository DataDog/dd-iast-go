// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMergeByLine merges 2 profiles that give different blocks to the same lines of a.go. Each profile also has
// a file that the other one does not have.
//
//   - Lines 10 and 11: both profiles have a block, the first one has more lines in it (12, a closing brace).
//   - Lines 14 and 15: the block of the first profile starts 1 line before the block of the second one.
//   - Line 19: the first profile has 2 blocks on it, with the counts 4 and 0. The second profile has no block.
//   - Line 21: the same block in both profiles.
func TestMergeByLine(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("testdata", "merged.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var out, errors bytes.Buffer
	if code := run([]string{filepath.Join("testdata", "oldstable.txt"), filepath.Join("testdata", "stable.txt")}, &out, &errors); code != 0 {
		t.Fatalf("exit code %d: %s", code, errors.String())
	}
	if got := out.String(); got != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Errorf("merged profile:\n%s\nwant:\n%s", got, want)
	}
}

// TestMergeKeepsCoveredLines checks the rule of the merge on its own output and inputs: a line that the output
// has is covered when 1 input covers it.
func TestMergeKeepsCoveredLines(t *testing.T) {
	var out, errors bytes.Buffer
	paths := []string{filepath.Join("testdata", "oldstable.txt"), filepath.Join("testdata", "stable.txt")}
	if code := run(paths, &out, &errors); code != 0 {
		t.Fatalf("exit code %d: %s", code, errors.String())
	}
	_, merged, err := readProfile(&out)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		file, err := os.Open(path) //nolint:gosec // The path is a test data file.
		if err != nil {
			t.Fatal(err)
		}
		_, files, err := readProfile(file)
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		for name, counts := range files {
			for line, count := range counts {
				if total, ok := merged[name][line]; ok && count > 0 && total == 0 {
					t.Errorf("%s:%d is covered in %s, and not covered in the merged profile", name, line, path)
				}
			}
		}
	}
}

func TestMergeOfOneProfileKeepsItsLines(t *testing.T) {
	var out, errors bytes.Buffer
	if code := run([]string{filepath.Join("testdata", "stable.txt")}, &out, &errors); code != 0 {
		t.Fatalf("exit code %d: %s", code, errors.String())
	}
	want := "mode: atomic\n" +
		"example.com/m/a.go:10.1,10.2 1 9\nexample.com/m/a.go:11.1,11.2 1 9\nexample.com/m/a.go:15.1,15.2 1 301354\n" +
		"example.com/m/a.go:17.1,17.2 1 0\nexample.com/m/a.go:18.1,18.2 1 0\nexample.com/m/a.go:21.1,21.2 1 1\n" +
		"example.com/m/new.go:8.1,8.2 1 0\nexample.com/m/new.go:9.1,9.2 1 2\n"
	if got := out.String(); got != want {
		t.Errorf("merged profile:\n%s\nwant:\n%s", got, want)
	}
}

func TestMergeRejectsWrongInput(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := write("good.txt", "mode: atomic\na.go:1.1,2.2 1 1\n")
	for _, tc := range []struct {
		name    string
		paths   []string
		code    int
		message string
	}{
		{"no profile", nil, 2, "usage: covermerge"},
		{"a file that does not exist", []string{filepath.Join(dir, "none.txt")}, 1, "none.txt"},
		{"no mode line", []string{write("nomode.txt", "a.go:1.1,2.2 1 1\n")}, 1, "no mode line"},
		{"another mode", []string{good, write("set.txt", "mode: set\na.go:1.1,2.2 1 1\n")}, 1, "the mode is set"},
		{"2 fields", []string{write("fields.txt", "mode: atomic\na.go:1.1,2.2 1\n")}, 1, "line 2: "},
		{"only spaces", []string{write("spaces.txt", "mode: atomic\n  \n")}, 1, "is not a block"},
		{"no file name", []string{write("name.txt", "mode: atomic\n1.1,2.2 1 1\n")}, 1, "is not a block"},
		{"no end", []string{write("end.txt", "mode: atomic\na.go:1.1 1 1\n")}, 1, "is not a block"},
		{"a start that is not a number", []string{write("start.txt", "mode: atomic\na.go:x.1,2.2 1 1\n")}, 1, "is not a block"},
		{"an end that is not a number", []string{write("last.txt", "mode: atomic\na.go:1.1,y.2 1 1\n")}, 1, "is not a block"},
		{"a count that is not a number", []string{write("count.txt", "mode: atomic\na.go:1.1,2.2 1 -1\n")}, 1, "is not a block"},
	} {
		var out, errors bytes.Buffer
		if code := run(tc.paths, &out, &errors); code != tc.code || !strings.Contains(errors.String(), tc.message) {
			t.Errorf("%s: exit code %d, want %d; message %q, want %q in it", tc.name, code, tc.code, errors.String(), tc.message)
		}
		if out.Len() != 0 {
			t.Errorf("%s: the command wrote %q", tc.name, out.String())
		}
	}
}
