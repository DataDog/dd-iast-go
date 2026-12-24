// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func isStringExpression(expr ast.Expr, names, slices, returns map[string]bool) bool {
	switch e := expr.(type) {
	case *ast.BasicLit:
		return e.Kind == token.STRING
	case *ast.Ident:
		return names[e.Name]
	case *ast.ParenExpr:
		return isStringExpression(e.X, names, slices, returns)
	case *ast.BinaryExpr:
		return isStringExpression(e.X, names, slices, returns) || isStringExpression(e.Y, names, slices, returns)
	case *ast.SliceExpr:
		return isStringExpression(e.X, names, slices, returns)
	case *ast.IndexExpr:
		if id, ok := e.X.(*ast.Ident); ok {
			return slices[id.Name]
		}
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok {
			return id.Name == "string" || returns[id.Name]
		}
	}
	return false
}

func checkRuntimeReentry(source []byte) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "runtime_inject.go", source, 0)
	if err != nil {
		return err
	}
	funcs := make(map[string]*ast.FuncDecl)
	returns := make(map[string]bool)
	var pending []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil {
			continue
		}
		funcs[fn.Name.Name] = fn
		if fn.Type.Results != nil && len(fn.Type.Results.List) == 1 {
			if id, ok := fn.Type.Results.List[0].Type.(*ast.Ident); ok && id.Name == "string" {
				returns[fn.Name.Name] = true
			}
		}
		if strings.HasPrefix(fn.Name.Name, "ddiastHeap") || strings.HasPrefix(fn.Name.Name, "ddiastTainted") || fn.Name.Name == "ddiastHookReady" ||
			fn.Name.Name == "ddiastRecordRanges" || fn.Name.Name == "ddiastApplyRanges" || fn.Name.Name == "ddiastReadAllIsReady" {
			pending = append(pending, fn.Name.Name)
		}
	}
	protected := map[string]string{
		"concatstrings": "ddiastHeapConcatstrings", "concatbytes": "ddiastHeapConcatbytes",
		"slicebytetostring": "ddiastHeapSlicebytetostring", "stringtoslicebyte": "ddiastHeapStringtoslicebyte",
		"stringtoslicerune": "ddiastHeapStringtoslicerune", "slicerunetostring": "ddiastHeapSlicerunetostring",
		"growslice": "ddiastHeapGrowslice", "growsliceBuf": "",
	}
	seen := make(map[string]bool)
	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		fn := funcs[name]
		if fn == nil || seen[name] || fn.Body == nil {
			continue
		}
		seen[name] = true
		stringsSeen := make(map[string]bool)
		stringSlices := make(map[string]bool)
		for _, field := range fn.Type.Params.List {
			if id, ok := field.Type.(*ast.Ident); ok && id.Name == "string" {
				for _, n := range field.Names {
					stringsSeen[n.Name] = true
				}
			}
			if array, ok := field.Type.(*ast.ArrayType); ok {
				if id, ok := array.Elt.(*ast.Ident); ok && id.Name == "string" {
					for _, n := range field.Names {
						stringSlices[n.Name] = true
					}
				}
			}
		}
		var problem error
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			if problem != nil {
				return false
			}
			switch n := node.(type) {
			case *ast.RangeStmt:
				if source, ok := n.X.(*ast.Ident); ok && stringSlices[source.Name] {
					if value, ok := n.Value.(*ast.Ident); ok {
						stringsSeen[value.Name] = true
					}
				}
			case *ast.ValueSpec:
				if id, ok := n.Type.(*ast.Ident); ok && id.Name == "string" {
					for _, name := range n.Names {
						stringsSeen[name.Name] = true
					}
				}
			case *ast.AssignStmt:
				if n.Tok == token.ADD_ASSIGN && len(n.Lhs) == 1 && isStringExpression(n.Lhs[0], stringsSeen, stringSlices, returns) {
					problem = fmt.Errorf("%s: string addition", fset.Position(n.Pos()))
				}
				if len(n.Lhs) == len(n.Rhs) {
					for i, rhs := range n.Rhs {
						if id, ok := n.Lhs[i].(*ast.Ident); ok && isStringExpression(rhs, stringsSeen, stringSlices, returns) {
							stringsSeen[id.Name] = true
						}
					}
				}
			case *ast.BinaryExpr:
				if n.Op == token.ADD && (isStringExpression(n.X, stringsSeen, stringSlices, returns) || isStringExpression(n.Y, stringsSeen, stringSlices, returns)) {
					problem = fmt.Errorf("%s: string addition", fset.Position(n.Pos()))
				}
			case *ast.CallExpr:
				if id, ok := n.Fun.(*ast.Ident); ok {
					if id.Name == "append" || id.Name == "string" {
						problem = fmt.Errorf("%s: %s call", fset.Position(n.Pos()), id.Name)
					} else if caller, hooked := protected[id.Name]; hooked && caller != name {
						problem = fmt.Errorf("%s: unprotected %s call", fset.Position(n.Pos()), id.Name)
					} else if funcs[id.Name] != nil {
						pending = append(pending, id.Name)
					}
				} else if typ, ok := n.Fun.(*ast.ArrayType); ok && typ.Len == nil {
					if id, ok := typ.Elt.(*ast.Ident); ok && (id.Name == "byte" || id.Name == "rune") {
						problem = fmt.Errorf("%s: slice conversion", fset.Position(n.Pos()))
					}
				}
			}
			return true
		})
		if problem != nil {
			return problem
		}
	}
	return nil
}

func TestRuntimeHooksDoNotReenter(t *testing.T) {
	source, err := os.ReadFile("runtime_inject.go")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkRuntimeReentry(source); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(source), "func ddiastHeapConcatstrings(a []string) string {", "func ddiastHeapConcatstrings(a []string) string {\n_ = \"a\" + \"b\"", 1)
	if changed == string(source) || checkRuntimeReentry([]byte(changed)) == nil {
		t.Fatal("string addition negative control passed")
	}
	changed = strings.Replace(string(source), "func ddiastTaintedStrings(a []string) bool {", "func ddiastTaintedStrings(a []string) bool {\n_ = concatstrings(nil, a)", 1)
	if changed == string(source) || checkRuntimeReentry([]byte(changed)) == nil {
		t.Fatal("unprotected runtime call negative control passed")
	}
}
