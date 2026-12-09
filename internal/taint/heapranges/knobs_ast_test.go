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

func knobPayloads(file *ast.File) (map[string]bool, error) {
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		payloads := make(map[string]bool)
		found := false
		for _, spec := range gen.Specs {
			value := spec.(*ast.ValueSpec)
			for _, name := range value.Names {
				if name.Name == "ddiastTestKnobs" {
					found = true
				} else {
					payloads[name.Name] = true
				}
			}
		}
		if found {
			if !payloads["ddiastRangeLimit"] || len(payloads) == 0 {
				return nil, fmt.Errorf("incomplete knob payload block")
			}
			return payloads, nil
		}
	}
	return nil, fmt.Errorf("knob word not found")
}

func knobBitCondition(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(node ast.Node) bool {
		binary, ok := node.(*ast.BinaryExpr)
		if !ok || binary.Op != token.AND {
			return true
		}
		left, lok := binary.X.(*ast.Ident)
		right, rok := binary.Y.(*ast.Ident)
		if lok && rok && left.Name == "knobs" && strings.HasPrefix(right.Name, "ddiastKnob") {
			found = true
		}
		return true
	})
	return found
}

func checkKnobSource(source []byte) error {
	file, err := parser.ParseFile(token.NewFileSet(), "runtime_inject.go", source, parser.ParseComments)
	if err != nil {
		return err
	}
	payloads, err := knobPayloads(file)
	if err != nil {
		return err
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		name := fn.Name.Name
		testOnly := false
		if fn.Doc != nil {
			for _, comment := range fn.Doc.List {
				if strings.HasPrefix(comment.Text, "//go:linkname "+name+" ") && strings.Contains(comment.Text, "/heapranges.test") {
					testOnly = true
				}
			}
		}
		allowed := strings.HasPrefix(name, "ddiastKnob") || testOnly
		var violations []string
		var guards [][2]token.Pos
		writes := make(map[token.Pos]bool)
		loads := 0
		knobsSource := false
		for _, field := range fn.Type.Params.List {
			for _, param := range field.Names {
				if param.Name == "knobs" {
					knobsSource = true
				}
			}
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			if branch, ok := node.(*ast.IfStmt); ok && knobBitCondition(branch.Cond) {
				guards = append(guards, [2]token.Pos{branch.Body.Pos(), branch.Body.End()})
			}
			if assign, ok := node.(*ast.AssignStmt); ok && len(assign.Lhs) == 1 && len(assign.Rhs) == 1 {
				lhs, lok := assign.Lhs[0].(*ast.Ident)
				call, cok := assign.Rhs[0].(*ast.CallExpr)
				if lok && cok && lhs.Name == "knobs" {
					selector, sok := call.Fun.(*ast.SelectorExpr)
					if sok {
						id, iok := selector.X.(*ast.Ident)
						knobsSource = knobsSource || iok && id.Name == "ddiastTestKnobs" && selector.Sel.Name == "Load"
					}
				}
			}
			if selector, ok := node.(*ast.SelectorExpr); ok {
				if id, ok := selector.X.(*ast.Ident); ok {
					if id.Name == "ddiastTestKnobs" && selector.Sel.Name == "Load" {
						loads++
					}
					if payloads[id.Name] && selector.Sel.Name == "Store" {
						writes[id.Pos()] = true
					}
				}
			}
			return true
		})
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			id, ok := node.(*ast.Ident)
			if !ok {
				return true
			}
			if !allowed && payloads[id.Name] && !writes[id.Pos()] {
				violations = append(violations, "payload "+id.Name)
			}
			if (name == "ddiastMayHaveTaint" || name == "ddiastClassify") && (id.Name == "ddiastTestKnobs" || payloads[id.Name]) {
				violations = append(violations, "fast path references "+id.Name)
			}
			return true
		})
		if loads > 1 {
			violations = append(violations, "multiple knob loads")
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok || !strings.HasPrefix(id.Name, "ddiastKnob") {
				return true
			}
			guarded := false
			for _, guard := range guards {
				if guard[0] < call.Pos() && call.End() < guard[1] {
					guarded = true
				}
			}
			if !guarded || !knobsSource {
				violations = append(violations, "unguarded helper "+id.Name)
			}
			return true
		})
		if len(violations) != 0 {
			return fmt.Errorf("%s: %s", name, strings.Join(violations, ", "))
		}
	}
	return nil
}

func TestKnobWordGuardsEveryKnob(t *testing.T) {
	source, err := os.ReadFile("runtime_inject.go")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkKnobSource(source); err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string]string{
		"payload":     "\nfunc ddiastBadPayload() { _ = ddiastRangeLimit.Load() }\n",
		"owner":       "\nfunc ddiastBadOwner() { _ = ddiastTestOwner.Load() }\n",
		"rune length": "\nfunc ddiastBadRuneLength() { _ = ddiastTestRuneLength.Load() }\n",
		"rune gate":   "\nfunc ddiastBadRuneGate() { _ = ddiastTestRuneGate.Load() }\n",
		"hook counts": "\nfunc ddiastBadCounts() { _ = ddiastHookCounts[0].Load() }\n",
		"helper":      "\nfunc ddiastBadHelper() { ddiastKnobGetRangeLimit() }\n",
	} {
		t.Run(name, func(t *testing.T) {
			changed := append(append([]byte(nil), source...), extra...)
			if err := checkKnobSource(changed); err == nil {
				t.Fatal("invalid source passed")
			}
		})
	}
}
