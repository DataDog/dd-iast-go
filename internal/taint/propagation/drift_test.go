// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var updateReadAllGolden = flag.Bool("update-readall-golden", false, "update the io.ReadAll drift goldens")

// TestReadAllDrift fails when io.ReadAll changes: the wrapper relies on how it calls Read and builds its result.
func TestReadAllDrift(t *testing.T) {
	version := runtime.Version()
	minor := ""
	for _, candidate := range []string{"go1.26", "go1.27"} {
		if strings.HasPrefix(version, candidate+".") || version == candidate {
			minor = candidate
		}
	}
	if minor == "" {
		t.Skipf("unsupported Go version %s", version)
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(strings.TrimSpace(string(root)), "src", "io", "io.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, decl := range f.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "ReadAll" {
			var body bytes.Buffer
			if err := format.Node(&body, fset, fn); err != nil {
				t.Fatal(err)
			}
			got = fmt.Sprintf("io.ReadAll %x\n", sha256.Sum256(body.Bytes()))
		}
	}
	if got == "" {
		t.Fatal("io.ReadAll not found")
	}
	path := filepath.Join("testdata", minor+".golden")
	if *updateReadAllGolden {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // The path is derived from a fixed Go version list.
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("io.ReadAll changed for %s", minor)
	}
}
