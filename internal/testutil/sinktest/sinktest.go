// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package sinktest holds the test code that the injection detections share.
package sinktest

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"testing"
)

// TrackingSupported reports whether taint tracking works on the platform and
// with the build settings.
func TrackingSupported(goos, goarch string, settings []debug.BuildSetting) bool {
	if (goos != "linux" && goos != "darwin") || (goarch != "amd64" && goarch != "arm64") {
		return false
	}
	for _, setting := range settings {
		if (setting.Key == "-asan" || setting.Key == "-msan") && setting.Value == "true" {
			return false
		}
	}
	return true
}

var minorPattern = regexp.MustCompile(`go1\.[0-9]+`)

// GoldenPath returns the golden file of the Go minor version in version.
func GoldenPath(version string) (string, error) {
	minor := minorPattern.FindString(version)
	if minor == "" {
		return "", fmt.Errorf("unknown Go version %q", version)
	}
	return filepath.Join("testdata", minor+".golden"), nil
}

// Drift compares the bodies of the functions of one standard library file with
// the golden file of the current Go minor version. Each name is "Function" or
// "*Receiver.Method". A Go version with no golden file is a failure: the hooks
// were not checked against it.
func Drift(t *testing.T, update bool, file string, names ...string) {
	t.Helper()
	if err := drift(update, file, names); err != nil {
		t.Fatal(err)
	}
}

func drift(update bool, file string, names []string) error {
	path, err := GoldenPath(runtime.Version())
	if err != nil {
		return err
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return err
	}
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		wanted[name] = true
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(strings.TrimSpace(string(root)), "src", file), nil, 0)
	if err != nil {
		return err
	}
	var lines []string
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		name := fn.Name.Name
		if fn.Recv != nil {
			var receiver bytes.Buffer
			if err := format.Node(&receiver, fset, fn.Recv.List[0].Type); err != nil {
				return err
			}
			name = receiver.String() + "." + name
		}
		if !wanted[name] {
			continue
		}
		var body bytes.Buffer
		if err := format.Node(&body, fset, fn); err != nil {
			return err
		}
		lines = append(lines, fmt.Sprintf("%s %x", name, sha256.Sum256(body.Bytes())))
		delete(wanted, name)
	}
	if len(wanted) != 0 {
		return fmt.Errorf("missing functions in %s: %v", file, wanted)
	}
	sort.Strings(lines)
	got := strings.Join(lines, "\n") + "\n"
	if update {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			return err
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // The path is built from the Go version.
	if err != nil {
		return fmt.Errorf("no golden file for %s: %w", runtime.Version(), err)
	}
	if strings.ReplaceAll(string(want), "\r\n", "\n") != got {
		return fmt.Errorf("sink bodies of %s changed: compare with %s", file, path)
	}
	return nil
}
