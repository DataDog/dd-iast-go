// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
)

var updateRuntimeGolden = flag.Bool("update", false, "update the runtime drift golden")

var runtimeFunctions = map[string]bool{
	"spanOfHeap": true, "(*mspan).objIndex": true, "(*mspan).base": true,
	"acquirem": true, "releasem": true, "noescape": true, "KeepAlive": true,
	"(*mspan).countAlloc": true, "(*mspan).isFree": true, "(*mcache).addReusableNoscan": true,
	"(*mspan).init": true, "(*mheap).freeSpan": true, "(*mheap).freeManual": true,
	"freegc": true, "freeUserArenaChunk": true, "(*sweepLocked).sweep": true,
	"(*mspan).moveInlineMarks": true, "(*mspan).markBitsForIndex": true,
	"(*gcBits).bytep": true, "(*gcBits).bitp": true, "sysAlloc": true,
	"(*sysMemStat).add": true, "(puintptr).ptr": true, "(*mSpanStateBox).get": true,
	"getg": true, "gdestroy": true,
	"concatstrings": true, "concatbytes": true, "slicebytetostring": true,
	"stringtoslicebyte": true, "stringtoslicerune": true, "slicerunetostring": true,
	"growslice": true, "growsliceBuf": true,
	"concatstring2": true, "concatstring3": true, "concatstring4": true, "concatstring5": true,
	"concatbyte2": true, "concatbyte3": true, "concatbyte4": true, "concatbyte5": true,
	"growsliceNoAlias": true, "growsliceBufNoAlias": true,
	"rawstringtmp": true, "rawstring": true, "rawbyteslice": true, "rawruneslice": true,
	"stringDataOnStack": true, "encoderune": true,
}

var runtimeCalls = map[string]bool{
	"countAlloc": true, "addReusableNoscan": true, "init": true,
	"freeSpan": true, "freeManual": true, "freegc": true, "freeUserArenaChunk": true,
}

func runtimeNode(fset *token.FileSet, n any) string {
	var b bytes.Buffer
	if err := format.Node(&b, fset, n); err != nil {
		panic(err)
	}
	return b.String()
}

func runtimeFunctionName(fset *token.FileSet, f *ast.FuncDecl) string {
	if f.Recv == nil {
		return f.Name.Name
	}
	return "(" + runtimeNode(fset, f.Recv.List[0].Type) + ")." + f.Name.Name
}

func runtimeSelectorName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	case *ast.ParenExpr:
		return runtimeSelectorName(e.X)
	case *ast.IndexExpr:
		return runtimeSelectorName(e.X)
	case *ast.IndexListExpr:
		return runtimeSelectorName(e.X)
	}
	return ""
}

func runtimeInitMethod(info *types.Info, selector *ast.SelectorExpr) (bool, error) {
	selection := info.Selections[selector]
	if selection == nil {
		return false, fmt.Errorf("cannot resolve init receiver")
	}
	method, ok := selection.Obj().(*types.Func)
	if !ok {
		return false, nil
	}
	signature, ok := method.Type().(*types.Signature)
	if !ok || signature.Recv() == nil {
		return false, fmt.Errorf("init has no receiver")
	}
	receiver := types.Unalias(signature.Recv().Type())
	if pointer, ok := receiver.(*types.Pointer); ok {
		receiver = types.Unalias(pointer.Elem())
	}
	named, ok := receiver.(*types.Named)
	return ok && named.Obj().Name() == "mspan" && named.Obj().Pkg().Path() == "runtime", nil
}

func runtimeSnapshot(root string) ([]string, error) {
	paths, err := filepath.Glob(filepath.Join(root, "src", "runtime", "*.go"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no runtime Go files in %s", root)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil, err
		}
		if file.Name.Name == "runtime" {
			files = append(files, file)
		}
	}
	info := &types.Info{Selections: make(map[*ast.SelectorExpr]*types.Selection)}
	// The source set includes incompatible build tags; every init selector must still resolve.
	config := types.Config{Importer: importer.Default(), Error: func(error) {}}
	_, _ = config.Check("runtime", fset, files, info)
	var records []string
	found := make(map[string]bool)
	for _, file := range files {
		filename := filepath.Base(fset.Position(file.Pos()).Filename)
		var inspectErr error
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.Name == "mspan" || s.Name.Name == "gcBits" || s.Name.Name == "markBits" {
							records = append(records, "type "+filename+" "+runtimeNode(fset, s))
						}
					case *ast.ValueSpec:
						for _, name := range s.Names {
							if strings.HasPrefix(name.Name, "_KindSpecial") {
								records = append(records, "special "+filename+" "+runtimeNode(fset, s))
								break
							}
						}
					}
				}
			case *ast.FuncDecl:
				name := runtimeFunctionName(fset, d)
				if runtimeFunctions[name] {
					if d.Body == nil {
						records = append(records, "declaration "+filename+" "+runtimeNode(fset, d))
					} else {
						hash := sha256.Sum256([]byte(runtimeNode(fset, d.Body)))
						records = append(records, fmt.Sprintf("body %s %s %x", filename, name, hash))
					}
					found[name] = true
				}
				if d.Body == nil {
					continue
				}
				order := 0
				ast.Inspect(d.Body, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.CallExpr:
						called := runtimeSelectorName(n.Fun)
						matches := runtimeCalls[called]
						if called == "init" {
							selector, ok := n.Fun.(*ast.SelectorExpr)
							if !ok {
								inspectErr = fmt.Errorf("%s: cannot resolve init call", fset.Position(n.Pos()))
								return false
							}
							var err error
							matches, err = runtimeInitMethod(info, selector)
							if err != nil {
								inspectErr = fmt.Errorf("%s: %w", fset.Position(n.Pos()), err)
								return false
							}
						}
						if matches {
							records = append(records, "call "+filename+" "+name+" "+runtimeNode(fset, n))
						}
						if name == "(*sweepLocked).sweep" && (called == "newSpecialsIter" || called == "setMarkedNonAtomic" || called == "freeSpecial" || called == "spanHasNoSpecials" || called == "moveInlineMarks" || called == "countAlloc") {
							order++
							records = append(records, fmt.Sprintf("sweep order %03d %s", order, runtimeNode(fset, n)))
						}
					case *ast.Ident:
						if n.Name == "freegc" || n.Name == "freeUserArenaChunk" {
							records = append(records, "reference "+filename+" "+name+" "+n.Name)
						}
					case *ast.SelectorExpr:
						matches := runtimeCalls[n.Sel.Name]
						if n.Sel.Name == "init" {
							var err error
							matches, err = runtimeInitMethod(info, n)
							if err != nil {
								inspectErr = fmt.Errorf("%s: %w", fset.Position(n.Pos()), err)
								return false
							}
						}
						if matches {
							records = append(records, "reference "+filename+" "+name+" "+runtimeNode(fset, n))
						}
						if name == "(*sweepLocked).sweep" && n.Sel.Name == "specials" {
							order++
							records = append(records, fmt.Sprintf("sweep order %03d %s", order, runtimeNode(fset, n)))
						}
					case *ast.AssignStmt:
						for _, lhs := range n.Lhs {
							sel, ok := lhs.(*ast.SelectorExpr)
							if ok && (sel.Sel.Name == "freeindex" || sel.Sel.Name == "allocBits" || runtimeNode(fset, sel) == "h.spanalloc.zero") {
								records = append(records, "write "+filename+" "+name+" "+runtimeNode(fset, n))
							}
						}
					case *ast.IncDecStmt:
						sel, ok := n.X.(*ast.SelectorExpr)
						if ok && (sel.Sel.Name == "freeindex" || sel.Sel.Name == "allocBits") {
							records = append(records, "write "+filename+" "+name+" "+runtimeNode(fset, n))
						}
					case *ast.UnaryExpr:
						sel, ok := n.X.(*ast.SelectorExpr)
						if n.Op == token.AND && ok && (sel.Sel.Name == "freeindex" || sel.Sel.Name == "allocBits") {
							records = append(records, "address "+filename+" "+name+" "+runtimeNode(fset, n))
						}
					}
					return true
				})
			}
		}
		if inspectErr != nil {
			return nil, fmt.Errorf("%s: %w", filename, inspectErr)
		}
	}
	for name := range runtimeFunctions {
		if !found[name] {
			return nil, fmt.Errorf("runtime function %s not found", name)
		}
	}
	sort.Strings(records)
	return records, nil
}

var runtimeMinorPattern = regexp.MustCompile(`go1\.[0-9]+`)

func runtimeGoldenPath(version string) (string, error) {
	minor := runtimeMinorPattern.FindString(version)
	if minor == "" {
		return "", fmt.Errorf("unknown Go version %q", version)
	}
	return filepath.Join("testdata", "runtime-"+minor+".golden"), nil
}

var runtimeGOROOT = sync.OnceValues(func() (string, error) {
	output, err := testCommand("go", "env", "GOROOT").Output()
	return strings.TrimSpace(string(output)), err
})

func compareRuntimeGolden(path string, records []string) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	want, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		return err
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	got := []byte(strings.Join(records, "\n") + "\n")
	if !bytes.Equal(want, got) {
		wantLines, gotLines := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
		for i := 0; i < len(wantLines) && i < len(gotLines); i++ {
			if wantLines[i] != gotLines[i] {
				return fmt.Errorf("runtime snapshot differs from %s at line %d:\nwant: %s\ngot:  %s", path, i+1, wantLines[i], gotLines[i])
			}
		}
		return fmt.Errorf("runtime snapshot differs from %s in length", path)
	}
	return nil
}

func TestRuntimeGoldenLineEndings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.golden")
	for _, data := range []string{"first\nsecond\n", "first\r\nsecond\r\n"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := compareRuntimeGolden(path, []string{"first", "second"}); err != nil {
			t.Fatal(err)
		}
		if err := compareRuntimeGolden(path, []string{"first", "changed"}); err == nil {
			t.Fatal("changed record matched")
		}
	}
}

func changedRuntimeSnapshot(t *testing.T, file, old, replacement string) []string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "src", "runtime")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	goroot, err := runtimeGOROOT()
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.OpenRoot(goroot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = source.Close() }()
	destination, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = destination.Close() }()
	paths, err := filepath.Glob(filepath.Join(goroot, "src", "runtime", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		data, err := source.ReadFile(filepath.Join("src", "runtime", filepath.Base(path)))
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Base(path) == file {
			if bytes.Count(data, []byte(old)) != 1 {
				t.Fatalf("expected one occurrence of %q in %s", old, file)
			}
			data = bytes.Replace(data, []byte(old), []byte(replacement), 1)
			changed = true
		}
		if err := destination.WriteFile(filepath.Base(path), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !changed {
		t.Fatalf("runtime file %s not found", file)
	}
	records, err := runtimeSnapshot(root)
	if err != nil {
		t.Fatal(err)
	}
	return records
}

func containsRuntimeRecord(records []string, record string) bool {
	for _, item := range records {
		if item == record {
			return true
		}
	}
	return false
}

func TestRuntimeDrift(t *testing.T) {
	path, err := runtimeGoldenPath(runtime.Version())
	if err != nil {
		t.Fatal(err)
	}
	goroot, err := runtimeGOROOT()
	if err != nil {
		t.Fatal(err)
	}
	records, err := runtimeSnapshot(goroot)
	if err != nil {
		t.Fatal(err)
	}
	if *updateRuntimeGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = root.Close() }()
		if err := root.WriteFile(filepath.Base(path), []byte(strings.Join(records, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := compareRuntimeGolden(path, records); err != nil {
		t.Fatal(err)
	}

	t.Run("changed body", func(t *testing.T) {
		changed := changedRuntimeSnapshot(t, "mbitmap.go", "func (s *mspan) countAlloc() int {", "func (s *mspan) countAlloc() int { _ = 0;")
		if compareRuntimeGolden(path, changed) == nil {
			t.Fatal("changed body matched")
		}
	})
	t.Run("missing call", func(t *testing.T) {
		changed := changedRuntimeSnapshot(t, "mgcsweep.go", "s.countAlloc()", "0")
		call := "call mgcsweep.go (*sweepLocked).sweep s.countAlloc()"
		if !containsRuntimeRecord(records, call) || containsRuntimeRecord(changed, call) {
			t.Fatal("call-site inventory did not detect the removed call")
		}
		if compareRuntimeGolden(path, changed) == nil {
			t.Fatal("missing call matched")
		}
	})
	t.Run("unrelated init", func(t *testing.T) {
		changed := changedRuntimeSnapshot(t, "time.go", "t.init(goroutineReady, gp)", "t.init(goroutineReady, nil)")
		if err := compareRuntimeGolden(path, changed); err != nil {
			t.Fatalf("unrelated init changed the snapshot: %v", err)
		}
	})
	t.Run("mspan init method value", func(t *testing.T) {
		changed := changedRuntimeSnapshot(t, "mheap.go", "s.init(base, npages)", "f := s.init; f(base, npages)")
		call := "call mheap.go (*mheap).initSpan s.init(base, npages)"
		reference := "reference mheap.go (*mheap).initSpan s.init"
		if !containsRuntimeRecord(records, call) || containsRuntimeRecord(changed, call) || !containsRuntimeRecord(changed, reference) {
			t.Fatal("mspan init call and method value were not detected")
		}
	})
	t.Run("missing version", func(t *testing.T) {
		missing, err := runtimeGoldenPath("go1.999")
		if err != nil {
			t.Fatal(err)
		}
		if compareRuntimeGolden(missing, records) == nil {
			t.Fatal("missing golden matched")
		}
	})
}

func TestLoweringHookPoints(t *testing.T) {
	for file, pattern := range map[string]string{
		"orchestrion.yml": `(?m)^  - id: heap\.lowering\.\w+\r?$`,
		"otelc.yml":       `(?m)^lowering_\w+:\r?$`,
	} {
		rules, err := os.ReadFile(file) //nolint:gosec // The test reads the rule files of its package.
		if err != nil {
			t.Fatal(err)
		}
		if got := len(regexp.MustCompile(pattern).FindAll(rules, -1)); got != loweringHookPoints {
			t.Errorf("%s has %d rules for the runtime lowerings, and the telemetry counts %d hook points", file, got, loweringHookPoints)
		}
	}
}
