// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/testutil/nestedbuild"
)

const wovenPrefix = "github.com/DataDog/dd-iast-go/internal/taint/heapranges.woven"

type assemblyFunction struct {
	attributes string
	size       int
	lines      []string
	calls      []string
	bytes      []byte
}

var (
	assemblyHeader = regexp.MustCompile(`^(\S+) STEXT (.*\bsize=([0-9]+)\b.*)$`)
	assemblyCall   = regexp.MustCompile(`\b(?:CALL|BL|JMP)\s+([^\s]+)\(SB\)`)
)

func parseAssembly(output []byte) (map[string]assemblyFunction, error) {
	functions := make(map[string]assemblyFunction)
	var name string
	var fn assemblyFunction
	save := func() {
		if name != "" {
			if _, exists := functions[name]; !exists {
				functions[name] = fn
			}
		}
	}
	scan := bufio.NewScanner(bytes.NewReader(output))
	scan.Buffer(make([]byte, 4096), 1024*1024)
	for scan.Scan() {
		line := scan.Text()
		if match := assemblyHeader.FindStringSubmatch(line); match != nil {
			save()
			name = match[1]
			size, err := strconv.Atoi(match[3])
			if err != nil {
				return nil, err
			}
			fn = assemblyFunction{attributes: match[2], size: size}
			continue
		}
		if name == "" || !strings.HasPrefix(line, "\t0x") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 1 && len(fields[1]) == 2 {
			for _, field := range fields[1:] {
				if len(field) != 2 {
					break
				}
				value, err := strconv.ParseUint(field, 16, 8)
				if err != nil {
					break
				}
				fn.bytes = append(fn.bytes, byte(value))
			}
			continue
		}
		fn.lines = append(fn.lines, line)
		if match := assemblyCall.FindStringSubmatch(line); match != nil {
			fn.calls = append(fn.calls, match[1])
		}
	}
	save()
	return functions, scan.Err()
}

func checkFoldedHook(fn assemblyFunction, arch string) error {
	instructions := 0
	for _, line := range fn.lines {
		parts := strings.Split(line, "\t")
		if len(parts) < 3 {
			return fmt.Errorf("unexpected assembly line: %s", line)
		}
		op := parts[2]
		if op == "TEXT" || op == "FUNCDATA" || op == "PCDATA" {
			continue
		}
		instructions++
		if op != "RET" {
			return fmt.Errorf("unexpected instruction: %s", line)
		}
	}
	var ret []byte
	switch arch {
	case "amd64":
		ret = []byte{0xc3}
	case "arm64":
		ret = []byte{0xc0, 0x03, 0x5f, 0xd6}
	default:
		return fmt.Errorf("unsupported architecture %s", arch)
	}
	if instructions != 1 || fn.size > 16 || fn.size != len(fn.bytes) || len(fn.bytes) < len(ret) || !bytes.Equal(fn.bytes[:len(ret)], ret) {
		return fmt.Errorf("invalid folded hook: size=%d bytes=%x instructions=%d", fn.size, fn.bytes, instructions)
	}
	for _, b := range fn.bytes[len(ret):] {
		if b != 0 {
			return fmt.Errorf("nonzero folded hook padding: %x", fn.bytes)
		}
	}
	return nil
}

func checkAssembly(functions map[string]assemblyFunction, freegc bool, arch string) error {
	entrypoints := []string{
		wovenPrefix + "MayHaveTaint", wovenPrefix + "Any", wovenPrefix + "Ranges",
		wovenPrefix + "Clear", wovenPrefix + "Mark", wovenPrefix + "Set", wovenPrefix + "Copy", wovenPrefix + "Map",
		wovenPrefix + "RecordRanges", wovenPrefix + "ApplyRanges", "runtime.ddiastReadAllIsReady",
		"runtime.ddiastClassify", "runtime.ddiastSweepTaint", "runtime.ddiastReusableTaint",
	}
	for _, name := range entrypoints {
		fn, ok := functions[name]
		if !ok {
			return fmt.Errorf("missing function %s", name)
		}
		if !strings.Contains(" "+fn.attributes+" ", " nosplit ") {
			return fmt.Errorf("%s is not nosplit: %s", name, fn.attributes)
		}
		loads := 0
		for _, line := range fn.lines {
			if strings.Contains(line, "runtime.ddiastTestKnobs(SB)") {
				loads++
			}
		}
		if loads > 1 {
			return fmt.Errorf("%s references the knob word %d times", name, loads)
		}
		if name == wovenPrefix+"MayHaveTaint" || name == "runtime.ddiastClassify" {
			for _, line := range fn.lines {
				if strings.Contains(line, "runtime.ddiastTestKnobs(SB)") || knobPayloadReference(line) {
					return fmt.Errorf("%s references test controls: %s", name, line)
				}
			}
		}
		if name == "runtime.ddiastReusableTaint" {
			if freegc && (fn.size < 64 || loads != 1) {
				return fmt.Errorf("%s size=%d knob loads=%d with runtimefreegc", name, fn.size, loads)
			}
			if !freegc {
				if loads != 0 || len(fn.calls) != 0 {
					return fmt.Errorf("%s has knob references or calls without runtimefreegc", name)
				}
				if err := checkFoldedHook(fn, arch); err != nil {
					return fmt.Errorf("%s: %w", name, err)
				}
			}
		}
	}
	denied := []string{"runtime.gcWriteBarrier", "runtime.panicIndex", "runtime.panicBounds", "runtime.panicdivide", "runtime.panicshift", "runtime.panicunsafe", "runtime.panicmem", "runtime.throw", "runtime.mallocgc", "runtime.lock"}
	for _, root := range []string{"runtime.ddiastClassify", "runtime.ddiastSweepTaint", "runtime.ddiastReusableTaint"} {
		seen := make(map[string]bool)
		pending := []string{root}
		for len(pending) != 0 {
			name := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			if seen[name] {
				continue
			}
			seen[name] = true
			if root != "runtime.ddiastClassify" && (name == "runtime.ddiastRetireWriter" || strings.HasPrefix(name, "runtime.ddiastKnobWait")) {
				return fmt.Errorf("%s reaches test pause path %s", root, name)
			}
			for _, prefix := range denied {
				if root != "runtime.ddiastClassify" && strings.HasPrefix(name, prefix) {
					return fmt.Errorf("%s calls denied function %s", root, name)
				}
			}
			fn, ok := functions[name]
			if !ok {
				return fmt.Errorf("%s calls missing function %s", root, name)
			}
			if !strings.Contains(" "+fn.attributes+" ", " nosplit ") {
				return fmt.Errorf("%s calls non-nosplit function %s", root, name)
			}
			pending = append(pending, fn.calls...)
		}
	}
	return nil
}

func knobPayloadReference(line string) bool {
	for _, name := range []string{"ddiastRangeLimit", "ddiastSnapshotsOff", "ddiastClearFailures", "ddiastSetFailures", "ddiastCopyFailures", "ddiastMapFailures", "ddiastMarkFailures", "ddiastWriteNoEntry", "ddiastClearHooksOff", "ddiastWatchM", "ddiastWatchCount", "ddiastWatchPointers", "ddiastPauseReader", "ddiastReaderPaused", "ddiastSkipAnnounce", "ddiastPausePublish", "ddiastPublishPaused", "ddiastPauseBatch", "ddiastBatchPaused", "ddiastHoldStarted", "ddiastHoldRelease", "ddiastPausePop", "ddiastPopPaused", "ddiastPauseTimeout", "ddiastPauseRetire", "ddiastRetirePaused", "ddiastRetireRelease", "ddiastPauseSlab", "ddiastSlabPaused", "ddiastSlabRelease"} {
		if strings.Contains(line, "runtime."+name+"(SB)") {
			return true
		}
	}
	return false
}

func TestHookPauseReachability(t *testing.T) {
	functions := make(map[string]assemblyFunction)
	for _, name := range []string{
		wovenPrefix + "MayHaveTaint", wovenPrefix + "Any", wovenPrefix + "Ranges",
		wovenPrefix + "Clear", wovenPrefix + "Mark", wovenPrefix + "Set", wovenPrefix + "Copy", wovenPrefix + "Map",
		wovenPrefix + "RecordRanges", wovenPrefix + "ApplyRanges", "runtime.ddiastReadAllIsReady",
		"runtime.ddiastClassify", "runtime.ddiastSweepTaint", "runtime.ddiastReusableTaint",
	} {
		functions[name] = assemblyFunction{attributes: "nosplit"}
	}
	functions["runtime.ddiastReusableTaint"] = assemblyFunction{attributes: "nosplit", size: 64, lines: []string{"runtime.ddiastTestKnobs(SB)"}}
	if err := checkAssembly(functions, true, "arm64"); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{"runtime.ddiastSweepTaint", "runtime.ddiastReusableTaint"} {
		for _, target := range []string{"runtime.ddiastRetireWriter", "runtime.ddiastKnobWaitRetire", "runtime.ddiastKnobWaitFuture"} {
			fn := functions[root]
			fn.calls = []string{"runtime.bridge"}
			functions[root] = fn
			functions["runtime.bridge"] = assemblyFunction{attributes: "nosplit", calls: []string{target}}
			if err := checkAssembly(functions, true, "arm64"); err == nil || !strings.Contains(err.Error(), "reaches test pause path "+target) {
				t.Fatalf("%s reaching %s: %v", root, target, err)
			}
			fn.calls = nil
			functions[root] = fn
		}
	}
}

func TestFoldedHookControls(t *testing.T) {
	valid := assemblyFunction{size: 16, bytes: append([]byte{0xc0, 0x03, 0x5f, 0xd6}, make([]byte, 12)...), lines: []string{"\t0x0000 00000 (file:1)\tRET\t(R30)"}}
	if err := checkFoldedHook(valid, "arm64"); err != nil {
		t.Fatal(err)
	}
	badInstruction := valid
	badInstruction.lines = append(append([]string(nil), valid.lines...), "\t0x0004 00004 (file:1)\tMOVD\tR0, R1")
	badPadding := valid
	badPadding.bytes = append([]byte(nil), valid.bytes...)
	badPadding.bytes[15] = 1
	badSize := valid
	badSize.size = 17
	for _, bad := range []assemblyFunction{badInstruction, badPadding, badSize} {
		if err := checkFoldedHook(bad, "arm64"); err == nil {
			t.Fatal("invalid folded hook passed")
		}
	}
}

func TestCompileTimeLayoutChecks(t *testing.T) {
	if os.Getenv("DD_IAST_CODEGEN_CHECK") != "1" {
		t.Skip("set DD_IAST_CODEGEN_CHECK=1 to run the code generation checks")
	}
	if !build.Instrumented() {
		t.Fatal("code generation checks require a woven test")
	}
	tool := build.Tool()
	output, err := toolCommand(context.Background(), "go", "tool", "-n", tool).CombinedOutput()
	if err != nil {
		t.Fatalf("find %s: %v: %s", tool, err, output)
	}
	toolPath := strings.TrimSpace(string(output))
	goroot := goRoot(t)
	cache := t.TempDir()
	cases := []struct {
		name, goos, goarch string
		freegc             bool
	}{
		{"default_linux_amd64", "linux", "amd64", false},
		{"default_linux_arm64", "linux", "arm64", false},
		{"default_darwin_arm64", "darwin", "arm64", false},
		{"freegc_linux_amd64", "linux", "amd64", true},
		{"freegc_linux_arm64", "linux", "arm64", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cmd := toolCommand(context.Background(), toolPath, "go", "build", "-gcflags=runtime=-S", "-o", filepath.Join(dir, "program"), "./internal/codegenprog")
			experiment := ""
			if tc.freegc {
				experiment = "runtimefreegc"
			}
			cmd.Env = append(os.Environ(), "GOOS="+tc.goos, "GOARCH="+tc.goarch, "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOEXPERIMENT="+experiment, "GOCACHE="+cache,
				"GOROOT="+goroot, "PATH="+filepath.Join(goroot, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
			if tool == build.ToolOtelc {
				rules, err := filepath.Abs("../otelc.yml")
				if err != nil {
					t.Fatal(err)
				}
				cmd.Env = append(cmd.Env, "OTELC_RULES="+rules, "OTELC_WORK_DIR="+filepath.Join(dir, "otelc"))
			}
			output, err := nestedbuild.CombinedOutput(t, "codegenprog "+tc.name, 10*time.Minute, cmd)
			if err != nil {
				t.Fatalf("build %s: %v: %s", tc.name, err, output)
			}
			functions, err := parseAssembly(output)
			if err != nil {
				t.Fatal(err)
			}
			if err := checkAssembly(functions, tc.freegc, tc.goarch); err != nil {
				t.Fatal(err)
			}
			if err := checkLoweringAssembly(functions, tc.goarch); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// dropCounterWriters gives, for each function of the runtime source, the number of places that can write 1 of
// the 2 counters of dropped labels: a use of a counter that is not a call of Load, or the address of a counter.
func dropCounterWriters(source string) (map[string]int, error) {
	file, err := parser.ParseFile(token.NewFileSet(), "runtime_inject.go", source, 0)
	if err != nil {
		return nil, err
	}
	counter := func(expr ast.Expr) bool {
		switch value := expr.(type) {
		case *ast.Ident:
			return value.Name == "ddiastNoPDrop"
		case *ast.SelectorExpr:
			return value.Sel.Name == "dropped"
		}
		return false
	}
	writers := make(map[string]int)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			switch value := node.(type) {
			case *ast.SelectorExpr:
				if counter(value.X) && value.Sel.Name != "Load" {
					writers[fn.Name.Name]++
				}
			case *ast.UnaryExpr:
				if value.Op == token.AND && counter(value.X) {
					writers[fn.Name.Name]++
				}
			}
			return true
		})
	}
	return writers, nil
}

func TestDropCountersHaveOneWriter(t *testing.T) {
	source, err := os.ReadFile("../runtime_inject.go")
	if err != nil {
		t.Fatal(err)
	}
	writers, err := dropCounterWriters(string(source))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"ddiastCountDrop": 2, "ddiastPoisonNoProcessor": 1}
	if !maps.Equal(writers, want) {
		t.Fatalf("writers of the drop counters: got %v, want %v", writers, want)
	}
	inline := `package runtime

func ddiastCopy() {
	ddiastNoPDrop.Add(1)
	state := &ddiastRetireState[0]
	state.dropped.Store(state.dropped.Load() + 1)
}

func ddiastMap() {
	state := &ddiastRetireState[0]
	counter := &state.dropped
	counter.Add(1)
}

func ddiastClear() {
	counter := &ddiastNoPDrop
	counter.Add(1)
}

func ddiastDroppedWrites() uint64 {
	return ddiastNoPDrop.Load() + ddiastRetireState[0].dropped.Load()
}
`
	writers, err = dropCounterWriters(inline)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]int{"ddiastCopy": 2, "ddiastMap": 1, "ddiastClear": 1}; !maps.Equal(writers, want) {
		t.Fatalf("writers of the drop counters in the sample: got %v, want %v", writers, want)
	}
}
