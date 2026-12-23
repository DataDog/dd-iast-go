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

// checkRecordReadsNoBytes reports a use of the recorded pointer that could read its bytes.
func checkRecordReadsNoBytes(source []byte) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "runtime_inject.go", source, 0)
	if err != nil {
		return err
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "ddiastRecordRanges" {
			continue
		}
		allowed := make(map[*ast.Ident]bool)
		uses := 0
		var problem error
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.CallExpr:
				if callee, ok := n.Fun.(*ast.Ident); ok && (callee.Name == "ddiastClassify" || callee.Name == "KeepAlive") {
					for _, arg := range n.Args {
						if id, ok := arg.(*ast.Ident); ok {
							allowed[id] = true
						}
					}
				}
			case *ast.Ident:
				if n.Name == "p" {
					uses++
					if !allowed[n] && problem == nil {
						problem = fmt.Errorf("%s: the recorded pointer is used outside ddiastClassify and KeepAlive", fset.Position(n.Pos()))
					}
				}
			}
			return true
		})
		if problem == nil && uses != 2 {
			problem = fmt.Errorf("the recorded pointer has %d uses, want the classification and the keep-alive", uses)
		}
		return problem
	}
	return fmt.Errorf("ddiastRecordRanges not found")
}

func TestRangeLogReadsNoBytes(t *testing.T) {
	source, err := os.ReadFile("runtime_inject.go")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkRecordReadsNoBytes(source); err != nil {
		t.Fatal(err)
	}
	// The anchor is on one line: a checkout can have other line endings.
	const anchor = "ddiastRecordSlow(ranges, span, "
	changed := strings.Replace(string(source), anchor, "_ = *(*byte)(p)\n"+anchor, 1)
	if changed == string(source) || checkRecordReadsNoBytes([]byte(changed)) == nil {
		t.Fatal("byte read negative control passed")
	}
}

// TestExecutedCountWithoutRuntimeHooks checks the count functions in the state of a build that has no runtime hooks.
func TestExecutedCountWithoutRuntimeHooks(t *testing.T) {
	set, executed := runtimeSetExecutedCount, runtimeExecutedLowerings
	t.Cleanup(func() { runtimeSetExecutedCount, runtimeExecutedLowerings = set, executed })
	runtimeSetExecutedCount, runtimeExecutedLowerings = nil, nil

	SetExecutedCount(true)
	if got := ExecutedLowerings(); got != 0 {
		t.Errorf("%d hook invocations counted with no runtime hooks, want 0", got)
	}
}

// TestTakeOwnerTaintedWithoutRuntimeHooks checks the function in the state of a build that has no runtime hooks.
func TestTakeOwnerTaintedWithoutRuntimeHooks(t *testing.T) {
	take := runtimeTakeOwnerTainted
	t.Cleanup(func() { runtimeTakeOwnerTainted = take })
	runtimeTakeOwnerTainted = nil

	if got := TakeOwnerTainted(0); got != 0 {
		t.Errorf("%d objects counted with no runtime hooks, want 0", got)
	}
}
