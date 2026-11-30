// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func checkRuntimeDeclarations(source []byte) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "runtime_inject.go", source, 0)
	if err != nil {
		return err
	}
	want := map[string]string{
		"&memstats.other_sys": "*sysMemStat", "&gcController.mappedReady": "*ddheapatomic.Uint64",
		"(*sysMemStat).add": "func(*sysMemStat, int64)", "(*ddheapatomic.Uint64).Add": "func(*ddheapatomic.Uint64, int64) uint64",
		"spanOfHeap": "func(uintptr) *mspan", "(*mspan).objIndex": "func(*mspan, uintptr) uintptr", "(*mspan).base": "func(*mspan) uintptr",
		"getg": "func() *g", "&arm64HasATOMICS": "*bool", "noescape": "func(ddheapunsafe.Pointer) ddheapunsafe.Pointer",
		"acquirem": "func() *m", "releasem": "func(*m)", "puintptr.ptr": "func(puintptr) *p",
		"KeepAlive": "func(any)", "nanotime": "func() int64", "procyield": "func(uint32)", "osyield": "func()",
		"spanOf": "func(uintptr) *mspan", "stackalloc": "func(uint32) stack", "stackfree": "func(stack)",
		"systemstack": "func(func())", "freegc": "func(ddheapunsafe.Pointer, uintptr, bool) bool",
		"(*mSpanStateBox).get": "func(*mSpanStateBox) mSpanState", "mSpanInUse": "mSpanState", "mSpanManual": "mSpanState", "pageSize": "uintptr",
		"(*mspan).countAlloc": "func(*mspan) int", "(*mcache).addReusableNoscan": "func(*mcache, spanClass, uintptr)",
		"runtimeFreegcEnabled": "bool", "asanenabled": "bool", "msanenabled": "bool",
	}
	found := make(map[string]bool)
	arrays := map[string]bool{"ddheapgc.MaxObjsPerSpan - 1024": false, "1024 - ddheapgc.MaxObjsPerSpan": false}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok || value.Type == nil || len(value.Names) != 1 || value.Names[0].Name != "_" {
				continue
			}
			if len(value.Values) == 1 {
				var out bytes.Buffer
				if err := format.Node(&out, fset, value.Values[0]); err != nil {
					return err
				}
				if expected, ok := want[out.String()]; ok {
					var actual bytes.Buffer
					if err := format.Node(&actual, fset, value.Type); err != nil {
						return err
					}
					if actual.String() != expected {
						return fmt.Errorf("check for %s has type %s, want %s", out.String(), actual.String(), expected)
					}
					found[out.String()] = true
				}
			}
			if array, ok := value.Type.(*ast.ArrayType); ok {
				var out bytes.Buffer
				if err := format.Node(&out, fset, array.Len); err != nil {
					return err
				}
				if _, ok := arrays[out.String()]; ok {
					arrays[out.String()] = true
				}
			}
		}
	}
	for name := range want {
		if !found[name] {
			return fmt.Errorf("missing typed check for %s", name)
		}
	}
	for name, found := range arrays {
		if !found {
			return fmt.Errorf("missing array check for %s", name)
		}
	}
	return nil
}

func TestRuntimeTypedChecks(t *testing.T) {
	source, err := os.ReadFile("runtime_inject.go")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkRuntimeDeclarations(source); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(source), "= spanOfHeap", "= nil", 1)
	if changed == string(source) {
		t.Fatal("negative control did not change the source")
	}
	if err := checkRuntimeDeclarations([]byte(changed)); err == nil {
		t.Fatal("missing check passed")
	}
}
