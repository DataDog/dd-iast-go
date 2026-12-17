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
	"strings"
	"testing"
)

var updateDriftGoldens = flag.Bool("update-drift-goldens", false, "update the drift goldens of the text wrappers")

// functionHashes returns one line for each named function of a standard library package, with a hash of its
// source. A name is "function" or "receiver.method".
func functionHashes(t *testing.T, root, pkg string, names ...string) string {
	t.Helper()
	return functionHashesOfFiles(t, root, pkg, func(string) bool { return true }, names...)
}

// functionHashesOfFiles is functionHashes for the files of the package that the filter accepts: a package can
// have 2 functions with 1 name, in files with opposite build constraints.
func functionHashesOfFiles(t *testing.T, root, pkg string, accept func(file string) bool, names ...string) string {
	t.Helper()
	fset := token.NewFileSet()
	parsed, err := parser.ParseDir(fset, filepath.Join(root, "src", pkg), func(info os.FileInfo) bool { //nolint:staticcheck // The test needs only the syntax of each file.
		return !strings.HasSuffix(info.Name(), "_test.go") && accept(info.Name())
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	hashes := map[string]string{}
	for _, files := range parsed {
		for _, file := range files.Files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				name := fn.Name.Name
				if fn.Recv != nil && len(fn.Recv.List) == 1 {
					receiver := fn.Recv.List[0].Type
					if star, ok := receiver.(*ast.StarExpr); ok {
						receiver = star.X
					}
					if ident, ok := receiver.(*ast.Ident); ok {
						name = ident.Name + "." + name
					}
				}
				var source bytes.Buffer
				if err := format.Node(&source, fset, fn); err != nil {
					t.Fatal(err)
				}
				hashes[name] = fmt.Sprintf("%x", sha256.Sum256(source.Bytes()))
			}
		}
	}
	var lines strings.Builder
	for _, name := range names {
		hash, found := hashes[name]
		if !found {
			t.Fatalf("%s.%s not found", pkg, name)
		}
		fmt.Fprintf(&lines, "%s.%s %s\n", pkg, name, hash)
	}
	return lines.String()
}

// TestFmtDrift fails when a function that the fmt wrappers hook, or one whose behavior they rely on, changes.
// The wrappers find the place of each output from how these functions write their buffer.
func TestFmtDrift(t *testing.T) {
	if !supportedMinor() {
		t.Skipf("unsupported Go version %s", runtimeVersion())
	}
	minor := ""
	for _, candidate := range supportedMinors {
		if strings.HasPrefix(runtimeVersion(), candidate) {
			minor = candidate
		}
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	goroot := strings.TrimSpace(string(root))
	got := functionHashes(t, goroot, "fmt",
		"buffer.write", "buffer.writeString", "fmt.writePadding", "fmt.fmtSbx", "fmt.fmtQ", "pp.free",
		"fmt.pad", "fmt.padString", "fmt.truncateString", "fmt.fmtS", "fmt.fmtBs") +
		// The wrapper of fmtQ computes the size of each quoted rune as these functions write it.
		functionHashes(t, goroot, "strconv", "appendQuotedWith", "appendEscapedRune")
	path := filepath.Join("testdata", "fmt-"+minor+".golden")
	if *updateDriftGoldens {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // The path is derived from a fixed Go version list.
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("a function of fmt or strconv changed for %s:\n%s\nwant:\n%s", minor, got, want)
	}
}
