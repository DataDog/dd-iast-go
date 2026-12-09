// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sources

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

var updateSourceGolden = flag.Bool("update-source-golden", false, "update source drift goldens")

// TestSourceDrift fails when a hooked function, or a function that the labels of its result depend on, changes.
func TestSourceDrift(t *testing.T) {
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
	files := map[string][]string{
		"net/http/transfer.go":     {"http.*body.Read", "http.*body.readLocked"},
		"net/http/server.go":       {"http.*expectContinueReader.Read"},
		"net/http/cookie.go":       {"http.readCookies", "http.parseCookieValue"},
		"net/http/routing_tree.go": {"http.*routingNode.matchPath"},
		"net/http/request.go": {
			"http.*Request.FormValue", "http.*Request.PostFormValue", "http.*Request.Cookie", "http.*Request.Cookies",
			"http.*Request.CookiesNamed", "http.*Request.PathValue", "http.*Request.ParseForm", "http.parsePostForm",
		},
		"net/url/url.go": {"url.Values.Get", "url.parseQuery", "url.unescape", "url.*URL.EscapedPath"},
	}
	// The HTTP/2 body receiver is in net/http until go1.26, then in its own package.
	if minor == "go1.26" {
		files["net/http/h2_bundle.go"] = []string{"http.*http2requestBody.Read"}
	} else {
		files["net/http/internal/http2/server.go"] = []string{"http2.*requestBody.Read"}
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for file, names := range files {
		wanted := make(map[string]bool)
		for _, name := range names {
			wanted[name] = true
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, filepath.Join(strings.TrimSpace(string(root)), "src", file), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			name := f.Name.Name + "." + fn.Name.Name
			if fn.Recv != nil {
				var receiver bytes.Buffer
				if err := format.Node(&receiver, fset, fn.Recv.List[0].Type); err != nil {
					t.Fatal(err)
				}
				name = f.Name.Name + "." + receiver.String() + "." + fn.Name.Name
			}
			if !wanted[name] {
				continue
			}
			var body bytes.Buffer
			if err := format.Node(&body, fset, fn); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, fmt.Sprintf("%s %x", name, sha256.Sum256(body.Bytes())))
			delete(wanted, name)
		}
		if len(wanted) != 0 {
			t.Fatalf("%s: missing functions: %v", file, wanted)
		}
	}
	sort.Strings(lines)
	got := strings.Join(lines, "\n") + "\n"
	path := filepath.Join("testdata", minor+".golden")
	if *updateSourceGolden {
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
		t.Errorf("source function bodies changed for %s", minor)
	}
}
