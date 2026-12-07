// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package injection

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
	"sort"
	"strings"
	"testing"
)

var updateSinkGolden = flag.Bool("update-sink-golden", false, "update sink drift goldens")

func TestSinkDrift(t *testing.T) {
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
	wanted := map[string]bool{}
	for _, receiver := range []string{"*DB", "*Tx"} {
		for _, name := range []string{"Query", "QueryContext", "QueryRow", "QueryRowContext", "Exec", "ExecContext", "Prepare", "PrepareContext"} {
			wanted["sql."+receiver+"."+name] = true
		}
	}
	for _, name := range []string{"QueryContext", "QueryRowContext", "ExecContext", "PrepareContext"} {
		wanted["sql.*Conn."+name] = true
	}
	for _, name := range []string{"Start", "Run", "Output", "CombinedOutput"} {
		wanted["exec.*Cmd."+name] = true
	}
	wanted["exec.Command"], wanted["exec.CommandContext"] = true, true
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, spec := range []struct{ pkg, file string }{{"sql", "database/sql/sql.go"}, {"exec", "os/exec/exec.go"}} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, filepath.Join(strings.TrimSpace(string(root)), "src", spec.file), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			name := spec.pkg + "." + fn.Name.Name
			if fn.Recv != nil {
				var receiver bytes.Buffer
				if err := format.Node(&receiver, fset, fn.Recv.List[0].Type); err != nil {
					t.Fatal(err)
				}
				name = spec.pkg + "." + receiver.String() + "." + fn.Name.Name
			}
			if !wanted[name] {
				continue
			}
			var body bytes.Buffer
			if err := format.Node(&body, fset, fn); err != nil {
				t.Fatal(err)
			}
			hash := sha256.Sum256(body.Bytes())
			lines = append(lines, fmt.Sprintf("%s %x", name, hash))
			delete(wanted, name)
		}
	}
	if len(wanted) != 0 {
		t.Fatalf("missing functions: %v", wanted)
	}
	sort.Strings(lines)
	got := strings.Join(lines, "\n") + "\n"
	path := filepath.Join("testdata", minor+".golden")
	if *updateSinkGolden {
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
		t.Errorf("sink bodies changed for %s", minor)
	}
}
