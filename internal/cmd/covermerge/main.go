// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Command covermerge merges Go cover profiles of the same source code that different Go versions made. It
// writes 1 profile, with 1 block for each line, on the standard output.
//
// The Go versions do not give the same blocks to the same code: a block of one version can start 1 line before
// the block of another one, or include the line of a closing brace. A merge that adds the counts of equal blocks
// keeps both blocks, and a line that 1 run covered also has a block with a count of 0. So the merge is by line:
//
//   - A line is executable when each profile that has the file has a block on the line.
//   - The count of a line is the sum, for each profile, of the largest count of its blocks on the line.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

// lineCounts gives, for each line of a file that a block of 1 profile covers, the largest count of these blocks.
type lineCounts map[int]uint64

// readProfile reads a cover profile. It returns its mode and the line counts of each file.
func readProfile(r io.Reader) (mode string, files map[string]lineCounts, err error) {
	files = map[string]lineCounts{}
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, 64<<10), 1<<20)
	for number := 1; scan.Scan(); number++ {
		line := scan.Text()
		if value, found := strings.CutPrefix(line, "mode: "); found {
			mode = value
			continue
		}
		if line == "" {
			continue
		}
		file, first, last, count, err := parseBlock(line)
		if err != nil {
			return "", nil, fmt.Errorf("line %d: %w", number, err)
		}
		counts := files[file]
		if counts == nil {
			counts = lineCounts{}
			files[file] = counts
		}
		for l := first; l <= last; l++ {
			if known, ok := counts[l]; !ok || count > known {
				counts[l] = count
			}
		}
	}
	if err := scan.Err(); err != nil {
		return "", nil, err
	}
	if mode == "" {
		return "", nil, fmt.Errorf("the profile has no mode line")
	}
	return mode, files, nil
}

// parseBlock reads a block line: "<file>:<line>.<column>,<line>.<column> <statements> <count>".
func parseBlock(line string) (file string, first, last int, count uint64, err error) {
	fields := strings.Fields(line)
	if len(fields) != 3 {
		return "", 0, 0, 0, fmt.Errorf("%q is not a block", line)
	}
	colon := strings.LastIndex(fields[0], ":")
	if colon < 0 {
		return "", 0, 0, 0, fmt.Errorf("%q is not a block", line)
	}
	file = fields[0][:colon]
	start, end, found := strings.Cut(fields[0][colon+1:], ",")
	if !found {
		return "", 0, 0, 0, fmt.Errorf("%q is not a block", line)
	}
	startLine, _, _ := strings.Cut(start, ".")
	endLine, _, _ := strings.Cut(end, ".")
	if first, err = strconv.Atoi(startLine); err != nil {
		return "", 0, 0, 0, fmt.Errorf("%q is not a block: %w", line, err)
	}
	if last, err = strconv.Atoi(endLine); err != nil {
		return "", 0, 0, 0, fmt.Errorf("%q is not a block: %w", line, err)
	}
	if count, err = strconv.ParseUint(fields[2], 10, 64); err != nil {
		return "", 0, 0, 0, fmt.Errorf("%q is not a block: %w", line, err)
	}
	return file, first, last, count, nil
}

// merge writes the profile of the lines that are executable in each of the profiles that have their file.
func merge(w io.Writer, mode string, profiles []map[string]lineCounts) error {
	names := map[string]bool{}
	for _, files := range profiles {
		for name := range files {
			names[name] = true
		}
	}
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	out := bufio.NewWriter(w)
	_, _ = fmt.Fprintf(out, "mode: %s\n", mode)
	for _, name := range sorted {
		var with []lineCounts
		for _, files := range profiles {
			if counts, ok := files[name]; ok {
				with = append(with, counts)
			}
		}
		lines := make([]int, 0, len(with[0]))
		for l := range with[0] {
			lines = append(lines, l)
		}
		sort.Ints(lines)
		for _, l := range lines {
			var total uint64
			executable := true
			for _, counts := range with {
				count, ok := counts[l]
				executable = executable && ok
				total += count
			}
			if executable {
				_, _ = fmt.Fprintf(out, "%s:%d.1,%d.2 1 %d\n", name, l, l, total)
			}
		}
	}
	return out.Flush()
}

// run merges the profiles of the named files into w. It returns the exit code of the command.
func run(paths []string, w, errors io.Writer) int {
	if len(paths) == 0 {
		_, _ = fmt.Fprintln(errors, "usage: covermerge <profile>...")
		return 2
	}
	mode := ""
	var profiles []map[string]lineCounts
	for _, path := range paths {
		file, err := os.Open(path) //nolint:gosec // The command reads the files that its caller names.
		if err != nil {
			_, _ = fmt.Fprintln(errors, err)
			return 1
		}
		profileMode, files, err := readProfile(file)
		_ = file.Close()
		if err != nil {
			_, _ = fmt.Fprintf(errors, "%s: %v\n", path, err)
			return 1
		}
		if mode != "" && profileMode != mode {
			_, _ = fmt.Fprintf(errors, "%s: the mode is %s, and the mode of %s is %s\n", path, profileMode, paths[0], mode)
			return 1
		}
		mode = profileMode
		profiles = append(profiles, files)
	}
	if err := merge(w, mode, profiles); err != nil {
		_, _ = fmt.Fprintln(errors, err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
