// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeclarations(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	for _, tc := range []struct {
		name   string
		source string
		want   string
		fail   bool
	}{
		{"declarations", "package example\nimport \"fmt\"\n// reason\nfunc example() { fmt.Println() }\n", "// reason\nfunc example() { fmt.Println() }", false},
		{"without imports", "package example\nvar x = 1\n", "var x = 1", false},
		{"no declarations", "package example\n", "", true},
		{"invalid source", "package example\nfunc (\n", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := root.WriteFile(tc.name+".go", []byte(tc.source), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := declarations(root, tc.name+".go")
			if (err != nil) != tc.fail || got != tc.want {
				t.Fatalf("declarations = %q, %v; want %q, error=%t", got, err, tc.want, tc.fail)
			}
		})
	}
	if _, err := declarations(root, "missing.go"); err == nil {
		t.Fatal("missing source accepted")
	}
}

func TestRun(t *testing.T) {
	for _, tc := range []struct {
		name, template, runtime, pkg string
		fail                         bool
	}{
		{"valid", "runtime:\n__RUNTIME__\npackage:\n__PACKAGE__\n", "package runtime\nvar runtimeValue = 1\n", "package example\nvar packageValue = 2\n", false},
		{"missing runtime", "__RUNTIME__\n__PACKAGE__", "", "package example\nvar x = 1\n", true},
		{"missing package", "__RUNTIME__\n__PACKAGE__", "package runtime\nvar x = 1\n", "", true},
		{"duplicate placeholder", "__RUNTIME__\n__RUNTIME__\n__PACKAGE__", "package runtime\nvar x = 1\n", "package example\nvar y = 2\n", true},
		{"missing placeholder", "__RUNTIME__", "package runtime\nvar x = 1\n", "package example\nvar y = 2\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, contents := range map[string]string{"orchestrion.yml.tmpl": tc.template, "runtime_inject.go": tc.runtime, "heapranges_inject.go": tc.pkg} {
				if contents != "" {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			t.Chdir(dir)
			err := run()
			if (err != nil) != tc.fail {
				t.Fatalf("run error = %v, want error=%t", err, tc.fail)
			}
			if !tc.fail {
				result, err := os.ReadFile("orchestrion.yml")
				if err != nil || !strings.Contains(string(result), "            var runtimeValue = 1") || !strings.Contains(string(result), "            var packageValue = 2") {
					t.Fatalf("result = %q, %v", result, err)
				}
			}
		})
	}
	t.Run("missing template", func(t *testing.T) {
		t.Chdir(t.TempDir())
		if err := run(); err == nil {
			t.Fatal("missing template accepted")
		}
	})
}
