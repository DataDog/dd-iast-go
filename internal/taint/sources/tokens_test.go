// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sources

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const moduleRoot = "../../.."

// bypassTokens is the list of the bypass tokens of the module: each token belongs to one hook. A hook sets
// its token on the goroutine before it calls the function that it wraps, so that the nested call runs the
// original code. Two hooks with one token would skip each other.
var bypassTokens = map[int]string{
	1: "concatstrings", 2: "concatbytes", 3: "slicebytetostring", 4: "stringtoslicebyte",
	5: "stringtoslicerune", 6: "slicerunetostring", 7: "growslice", 8: "growsliceBuf",
	9: "BeforeHandle", 10: "StartRequestSpan",
	20: "sink probe", 21: "sink probe", 22: "sink probe", 23: "sink probe", 24: "sink probe",
	25: "sink probe", 26: "sink probe", 27: "sink probe", 28: "sink probe", 29: "sink probe",
	30: "body.Read", 31: "http2requestBody.Read", 32: "requestBody.Read",
	33: "ReadAll", 34: "ReadAll self-test",
	35: "Values.Get", 36: "Request.FormValue", 37: "Request.PostFormValue",
	38: "Request.Cookie", 39: "Request.Cookies", 40: "Request.CookiesNamed", 41: "Request.PathValue",
	42: "Context.URLParam", 43: "URLParam", 44: "URLParamFromCtx",
	50: "buffer.write", 51: "buffer.writeString", 52: "fmt.writePadding", 53: "fmt.fmtSbx", 54: "fmt.fmtQ",
	// The hooks of strings, then of bytes, then of strconv, then of net/url.
	60: "Builder.Write", 61: "Builder.WriteString", 62: "Builder.grow", 63: "ToUpper", 64: "ToLower", 65: "Map",
	66: "Replacer.Replace", 67: "Replacer.WriteString",
	70: "Buffer.Write", 71: "Buffer.WriteString", 72: "Buffer.grow", 73: "Join", 74: "Repeat", 75: "Replace",
	76: "ToUpper", 77: "ToLower", 78: "Map",
	80: "quoteWith", 81: "unquote", 82: "AppendQuote", 83: "AppendQuoteToASCII", 84: "AppendQuoteToGraphic",
	90: "unescape", 91: "escape",
	120: "QuoteIdentifier", 121: "QuoteLiteral", 122: "BufferQuoteIdentifier",
	123: "Identifier.Sanitize", 124: "PgConn.EscapeString",
	// The readers of bufio, then of bytes, then of strings.
	100: "Reader.fill", 101: "Reader.Read", 102: "Reader.ReadBytes",
	110: "Reader.Read", 111: "Reader.ReadAt", 112: "Reader.Read", 113: "Reader.ReadAt",
	// The first implementation of encoding/json.
	130: "Decoder.refill", 131: "unquoteBytes", 132: "decodeState.valueQuoted", 133: "decodeState.literalStore",
	// The second implementation of encoding/json.
	134: "decoderState.fetch", 135: "AppendUnquote", 136: "makeString", 137: "unmarshalObjectAny",
	// The form reader of mime/multipart.
	140: "Reader.readForm",
}

var (
	// A call of a function of a hook with a number as its first argument gives a bypass token.
	ruleToken    = regexp.MustCompile(`\b(ddiastHookReady|ddiastSetGoroutineToken|ddiastTakeGoroutineToken|__dd_iast_\w+)\((\d+)[,)]`)
	aspectStart  = regexp.MustCompile(`(?m)^  - id: `)
	ruleStart    = regexp.MustCompile(`(?m)^[A-Za-z0-9_]+:\n`)
	aspectTarget = regexp.MustCompile(`(?m)^ +- name: (\w+)$`)
	aspectRecv   = regexp.MustCompile(`(?m)^ +- receiver: "?\*?[\w./-]*?(\w+)"?$`)
	ruleTarget   = regexp.MustCompile(`(?m)^    func: (\w+)$`)
	ruleRecv     = regexp.MustCompile(`(?m)^    recv: "?\*?(\w+)"?$`)
	// notTokenFunction has the functions of the hooks whose number is not a bypass token.
	notTokenFunction = map[string]bool{"__dd_iast_count_path_parameter_hooks": true}
	tokenFunction    = map[string]bool{
		"SetGoroutineToken": true, "TakeGoroutineToken": true, "ddiastSetGoroutineToken": true,
		"ddiastTakeGoroutineToken": true, "ddiastHookReady": true,
	}
)

// ruleFileTokens returns, for each token that a rule file uses, the hooked functions of the rules that use it.
// A rule with no hooked function has the name "".
func ruleFileTokens(text string, orchestrion bool) map[int][]string {
	start, target, recv := ruleStart, ruleTarget, ruleRecv
	if orchestrion {
		start, target, recv = aspectStart, aspectTarget, aspectRecv
	}
	found := make(map[int][]string)
	bounds := start.FindAllStringIndex(text, -1)
	for i, bound := range bounds {
		end := len(text)
		if i+1 < len(bounds) {
			end = bounds[i+1][0]
		}
		block := text[bound[0]:end]
		name := ""
		if match := target.FindStringSubmatch(block); match != nil {
			name = match[1]
			if match := recv.FindStringSubmatch(block); match != nil {
				name = match[1] + "." + name
			}
		}
		for _, match := range ruleToken.FindAllStringSubmatch(block, -1) {
			if notTokenFunction[match[1]] {
				continue
			}
			value, _ := strconv.Atoi(match[2])
			found[value] = append(found[value], name)
		}
	}
	return found
}

// goFileTokens returns the tokens that the calls of a Go file give to the token functions. An argument of the
// form 20 + index is the range of the 10 sink probes.
func goFileTokens(file *ast.File, constants map[string]int) []int {
	var found []int
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		name := ""
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			name = fun.Name
		case *ast.SelectorExpr:
			name = fun.Sel.Name
		}
		if !tokenFunction[name] {
			return true
		}
		arg := call.Args[0]
		if conversion, ok := arg.(*ast.CallExpr); ok && len(conversion.Args) == 1 {
			arg = conversion.Args[0]
		}
		switch arg := arg.(type) {
		case *ast.BasicLit:
			if value, err := strconv.Atoi(arg.Value); err == nil {
				found = append(found, value)
			}
		case *ast.Ident:
			if value, ok := constants[arg.Name]; ok {
				found = append(found, value)
			}
		case *ast.BinaryExpr:
			if base, ok := arg.X.(*ast.BasicLit); ok && arg.Op == token.ADD {
				if value, err := strconv.Atoi(base.Value); err == nil {
					for i := range 10 {
						found = append(found, value+i)
					}
				}
			}
		}
		return true
	})
	return found
}

func intConstants(file *ast.File, constants map[string]int) {
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			value := spec.(*ast.ValueSpec)
			for i, name := range value.Names {
				if i < len(value.Values) {
					if lit, ok := value.Values[i].(*ast.BasicLit); ok && lit.Kind == token.INT {
						if n, err := strconv.Atoi(lit.Value); err == nil {
							constants[name.Name] = n
						}
					}
				}
			}
		}
	}
}

func checkTokens(rules map[string]string, goTokens map[string][]int) error {
	used := make(map[int]bool)
	for path, text := range rules {
		for value, names := range ruleFileTokens(text, filepath.Base(path) == "orchestrion.yml") {
			used[value] = true
			hook, known := bypassTokens[value]
			if !known {
				return fmt.Errorf("%s: token %d is not in the token list", path, value)
			}
			for _, name := range names {
				if name != "" && name != hook {
					return fmt.Errorf("%s: token %d belongs to %s, and a rule of %s uses it", path, value, hook, name)
				}
			}
		}
	}
	for path, values := range goTokens {
		for _, value := range values {
			used[value] = true
			if _, known := bypassTokens[value]; !known {
				return fmt.Errorf("%s: token %d is not in the token list", path, value)
			}
		}
	}
	for value, hook := range bypassTokens {
		if !used[value] {
			return fmt.Errorf("token %d of %s is in the token list, and no rule or call uses it", value, hook)
		}
	}
	return nil
}

func TestBypassTokensAreUnique(t *testing.T) {
	rules := make(map[string]string)
	goTokens := make(map[string][]int)
	packages := make(map[string][]*ast.File)
	fset := token.NewFileSet()
	err := filepath.WalkDir(moduleRoot, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			// The other modules, the tool output, and the test programs, which use tokens of their own.
			if path != moduleRoot && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "benchmarks" || strings.HasSuffix(name, "test")) {
				return filepath.SkipDir
			}
			return nil
		}
		switch {
		case name == "orchestrion.yml" || name == "otelc.yml":
			text, err := os.ReadFile(path) //nolint:gosec // The test reads the rule files of its module.
			if err != nil {
				return err
			}
			rules[path] = string(text)
		case strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go"):
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			packages[filepath.Dir(path)] = append(packages[filepath.Dir(path)], file)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, files := range packages {
		constants := make(map[string]int)
		for _, file := range files {
			intConstants(file, constants)
		}
		for _, file := range files {
			if values := goFileTokens(file, constants); len(values) != 0 {
				path := fset.Position(file.Pos()).Filename
				goTokens[path] = append(goTokens[path], values...)
			}
		}
	}
	if len(rules) < 10 || len(goTokens) < 4 {
		t.Fatalf("%d rule files and %d Go files with tokens: the scan is incomplete", len(rules), len(goTokens))
	}
	if err := checkTokens(rules, goTokens); err != nil {
		t.Fatal(err)
	}

	// Negative controls: a token on a second hook, and a token that is not in the list.
	const path = "instrumentation/nethttp/otelc.yml"
	text := rules[filepath.Join(moduleRoot, path)]
	for name, changed := range map[string]string{
		"second hook": strings.Replace(text, "__dd_iast_enter_source(41)", "__dd_iast_enter_source(30)", 1),
		"new token":   strings.Replace(text, "__dd_iast_enter_source(41)", "__dd_iast_enter_source(45)", 1),
	} {
		if changed == text {
			t.Fatalf("%s: the control did not change %s", name, path)
		}
		if err := checkTokens(map[string]string{path: changed}, nil); err == nil || strings.Contains(err.Error(), "no rule or call uses it") {
			t.Fatalf("%s: the control passed: %v", name, err)
		}
	}
	// The same control on a hook of the standard library, whose function has the name of its package.
	for _, file := range []string{"instrumentation/stdlib/orchestrion.yml", "instrumentation/stdlib/otelc.yml"} {
		text := rules[filepath.Join(moduleRoot, file)]
		changed := strings.Replace(text, "__dd_iast_strconv_enter(80)", "__dd_iast_strconv_enter(100)", 1)
		if changed == text {
			t.Fatalf("the control did not change %s", file)
		}
		if err := checkTokens(map[string]string{file: changed}, nil); err == nil || strings.Contains(err.Error(), "no rule or call uses it") {
			t.Fatalf("%s: a hook of strconv with the token of a hook of bufio passed: %v", file, err)
		}
	}
}

// TestHookTargetsDoNotKeepPointers checks the promise of the hook declarations: they tell the compiler that the
// arguments do not escape, so that a hook adds no heap allocation to the function that it wraps.
func TestHookTargetsDoNotKeepPointers(t *testing.T) {
	targets := map[string]map[string]bool{
		"internal/taint/sources": {"BodyRead": true, "QueryValue": true, "RequestParameter": true, "CookieValue": true, "PathParameter": true, "WrappedPathParameter": true, "MultipartForm": true},
		"internal/taint/owner":   {"LabelBody": true, "Relabel": true, "RelabelWrapper": true},
		"internal/taint/propagation": {
			"EnterFmtFormatter": true, "FmtWrote": true, "FmtPadded": true, "FmtHex": true, "FmtQuoted": true, "FmtFreed": true,
			"EnterBufioFill": true, "BufioFillBefore": true, "BufioFillAfter": true, "EnterBufioRead": true, "BufioReadAfter": true,
			"BufioDirectBefore": true, "BufioDirectAfter": true, "BufioReadBytesAfter": true,
			"EnterBytesReader": true, "BytesReaderOffset": true, "BytesReaderCopied": true,
			"EnterStringsReader": true, "StringsReaderOffset": true, "StringsReaderCopied": true,
			"EnterJSONRefill": true, "JSONRefillBefore": true, "JSONRefillAfter": true,
			"EnterJSONLiteral": true, "JSONHideLiteral": true, "JSONShowLiteral": true,
			"EnterJSONUnquote": true, "JSONUnquoted": true, "EnterJSONValueQuoted": true, "JSONQuotedValue": true,
			"JSONUnmarshal": true,
		},
		"internal/taint/sanitizers": {"SQLString": true, "SQLStrings": true, "SQLEscaped": true, "SQLBuffer": true},
	}
	for dir, functions := range targets {
		pkg := "github.com/DataDog/dd-iast-go/" + dir
		cmd := exec.Command("go", "build", "-gcflags="+pkg+"=-m=2", "./"+dir) //nolint:gosec // The arguments are fixed package names.
		cmd.Dir = moduleRoot
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go build %s: %v: %s", dir, err, output)
		}
		decisions := make(map[string]string)
		for _, line := range strings.Split(string(output), "\n") {
			position, decision, ok := strings.Cut(line, ": ")
			if ok && (strings.HasSuffix(decision, " does not escape") || strings.HasPrefix(decision, "leaking param")) {
				decisions[position] = decision
			}
		}
		fset := token.NewFileSet()
		paths, err := filepath.Glob(filepath.Join(moduleRoot, dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		checked := 0
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || !functions[fn.Name.Name] {
					continue
				}
				delete(functions, fn.Name.Name)
				for _, field := range fn.Type.Params.List {
					kind := ""
					switch typ := field.Type.(type) {
					case *ast.Ident:
						kind = typ.Name
					case *ast.ArrayType:
						kind = "slice"
					case *ast.SelectorExpr:
						kind = typ.Sel.Name
					}
					// The method of a context can keep it: the caller gives a context that is already on the heap.
					if kind != "any" && kind != "string" && kind != "slice" && kind != "Pointer" {
						continue
					}
					for _, name := range field.Names {
						position := fset.Position(name.Pos())
						key := fmt.Sprintf("%s:%d:%d", filepath.Join(dir, filepath.Base(position.Filename)), position.Line, position.Column)
						if decisions[key] != name.Name+" does not escape" {
							t.Errorf("%s.%s: parameter %s: %q", dir, fn.Name.Name, name.Name, decisions[key])
						}
						checked++
					}
				}
			}
		}
		if len(functions) != 0 || checked == 0 {
			t.Errorf("%s: targets not found: %v (%d parameters checked)", dir, functions, checked)
		}
	}
}
