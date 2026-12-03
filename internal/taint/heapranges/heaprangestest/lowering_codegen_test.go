// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/testutil/nestedbuild"
)

var loweringNames = []string{
	"concatstrings", "concatbytes", "slicebytetostring", "stringtoslicebyte",
	"stringtoslicerune", "slicerunetostring", "growslice", "growsliceBuf",
}

var loweringHelpers = []string{
	"ddiastTaintedStrings", "ddiastTaintedBytes", "ddiastTaintedString", "ddiastTaintedRunes", "ddiastTaintedGrow",
	"ddiastHeapConcatstrings", "ddiastHeapConcatbytes", "ddiastHeapSlicebytetostring", "ddiastHeapStringtoslicebyte",
	"ddiastHeapStringtoslicerune", "ddiastHeapSlicerunetostring", "ddiastHeapGrowslice",
}

var (
	localsPattern = regexp.MustCompile(`\blocals=(0x[[:xdigit:]]+)`)
	escapeLine    = regexp.MustCompile(`^(.+\.go):[0-9]+(?::[0-9]+)?: (.*)$`)
	unnamedResult = regexp.MustCompile(`_unnamedRetVal([0-9]+)`)
)

func frameSize(fn assemblyFunction) (uint64, error) {
	m := localsPattern.FindStringSubmatch(fn.attributes)
	if m == nil {
		return 0, fmt.Errorf("missing locals in %s", fn.attributes)
	}
	return strconv.ParseUint(m[1], 0, 64)
}

func checkLoweringFrames(plain, woven map[string]assemblyFunction) error {
	for _, name := range loweringNames {
		name = "runtime." + name
		p, pok := plain[name]
		w, wok := woven[name]
		if !pok || !wok {
			return fmt.Errorf("missing %s: plain=%v woven=%v", name, pok, wok)
		}
		before, err := frameSize(p)
		if err != nil {
			return err
		}
		after, err := frameSize(w)
		if err != nil {
			return err
		}
		if after > before {
			return fmt.Errorf("%s frame grew: %#x to %#x", name, before, after)
		}
	}
	return nil
}

func checkLoweringAssembly(functions map[string]assemblyFunction, arch string) error {
	for _, name := range loweringNames {
		name = "runtime." + name
		fn, ok := functions[name]
		if !ok {
			return fmt.Errorf("missing %s", name)
		}
		gate, branch, loads := -1, -1, 0
		for i, line := range fn.lines {
			if strings.Contains(line, "runtime.ddiastHookReady(SB)") {
				return fmt.Errorf("%s does not inline readiness", name)
			}
			if strings.Contains(line, "runtime.ddiastHeapGate(SB)") {
				if gate >= 0 {
					return fmt.Errorf("%s references the gate twice", name)
				}
				gate = i
				if arch == "amd64" && strings.Contains(line, "\tMOVL\t") {
					loads++
				}
				continue
			}
			if gate >= 0 && branch < 0 {
				if arch == "arm64" && strings.Contains(line, "\tLDARW\t") {
					loads++
				}
				if strings.Contains(line, "\tBNE\t") || strings.Contains(line, "\tJNE\t") {
					branch = i
				}
			}
		}
		if gate < 0 || branch < 0 || loads != 1 {
			return fmt.Errorf("%s gate=%d branch=%d loads=%d", name, gate, branch, loads)
		}
		for _, line := range fn.lines[:branch] {
			if strings.Contains(line, "\tCALL\t") || strings.Contains(line, "\tBL\t") {
				return fmt.Errorf("%s calls before gate branch: %s", name, line)
			}
		}
	}
	for _, name := range loweringHelpers {
		fn, ok := functions["runtime."+name]
		if !ok {
			return fmt.Errorf("missing runtime.%s", name)
		}
		for _, call := range fn.calls {
			if strings.HasPrefix(call, "runtime.panic") || strings.HasPrefix(call, "runtime.goPanic") {
				return fmt.Errorf("runtime.%s calls %s", name, call)
			}
		}
	}
	return nil
}

// loweringProgram is the import path of the test program.
const loweringProgram = "github.com/DataDog/dd-iast-go/internal/taint/heapranges/heaprangestest/internal/lowerprog"

// loweringEscapeFlags asks the compiler for its decisions for the 2 packages that the escape checks read. For
// all the packages, the output of 1 build is 919 000 lines. Each package has its own flag, because Orchestrion
// does not accept a list of packages in 1 flag.
func loweringEscapeFlags() []string {
	return []string{"-gcflags=runtime=-m -m", "-gcflags=" + loweringProgram + "=-m -m"}
}

func escapeDecisions(output []byte) ([]string, error) {
	const program = loweringProgram
	packageName := ""
	var decisions []string
	scan := bufio.NewScanner(bytes.NewReader(output))
	scan.Buffer(make([]byte, 4096), 4*1024*1024)
	for scan.Scan() {
		line := scan.Text()
		if strings.HasPrefix(line, "# ") {
			packageName = strings.TrimPrefix(line, "# ")
			continue
		}
		if packageName != "runtime" && packageName != program {
			continue
		}
		m := escapeLine.FindStringSubmatch(line)
		if m == nil || strings.HasSuffix(m[2], ":") || strings.Contains(line, "ddiast") ||
			strings.Contains(line, "__dd_orchestrion_gls_") || strings.Contains(m[1], "gls_accessors.go") ||
			strings.Contains(m[1], "otelc.runtime_inject.go") {
			continue
		}
		if packageName == program && !strings.Contains(filepath.ToSlash(m[1]), "/lowerprog/") {
			continue
		}
		if !strings.Contains(m[2], "leaking param") && !strings.Contains(m[2], "does not escape") &&
			!strings.Contains(m[2], "escapes to heap") && !strings.Contains(m[2], "moved to heap") {
			continue
		}
		message := unnamedResult.ReplaceAllString(m[2], "~r${1}")
		decisions = append(decisions, packageName+"/"+filepath.Base(m[1])+": "+message)
	}
	sort.Strings(decisions)
	return decisions, scan.Err()
}

func compareEscapes(plain, woven []byte) error {
	a, err := escapeDecisions(plain)
	if err != nil {
		return err
	}
	b, err := escapeDecisions(woven)
	if err != nil {
		return err
	}
	if len(a) == 0 || len(b) == 0 {
		return fmt.Errorf("missing escape decisions: plain=%d woven=%d", len(a), len(b))
	}
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		return fmt.Errorf("escape decisions differ: plain=%d woven=%d", len(a), len(b))
	}
	return nil
}

func goRoot(t *testing.T) string {
	t.Helper()
	output, err := toolCommand(context.Background(), "go", "env", "GOROOT").CombinedOutput()
	if err != nil {
		t.Fatalf("find Go root: %v: %s", err, output)
	}
	return strings.TrimSpace(string(output))
}

func buildLowering(t *testing.T, tool, goos, arch, cache string, flags []string) []byte {
	t.Helper()
	dir := t.TempDir()
	args := []string{"go", "build"}
	if tool == "go" {
		args = []string{"build"}
	}
	args = append(args, flags...)
	args = append(args, "-o", filepath.Join(dir, "program"), "./internal/lowerprog")
	goroot := goRoot(t)
	executable := tool
	if tool == "go" {
		executable = filepath.Join(goroot, "bin", "go")
	}
	cmd := toolCommand(context.Background(), executable, args...)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+arch, "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOEXPERIMENT=", "GOCACHE="+cache,
		"GOROOT="+goroot, "PATH="+filepath.Join(goroot, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	if build.Tool() == build.ToolOtelc && tool != "go" {
		rules, err := filepath.Abs("../otelc.yml")
		if err != nil {
			t.Fatal(err)
		}
		cmd.Env = append(cmd.Env, "OTELC_RULES="+rules, "OTELC_WORK_DIR="+filepath.Join(dir, "otelc"))
	}
	output, err := nestedbuild.CombinedOutput(t, fmt.Sprintf("lowerprog %s/%s with %s", goos, arch, filepath.Base(tool)), 10*time.Minute, cmd)
	if err != nil {
		t.Fatalf("build %s/%s with %s: %v\n%s", goos, arch, tool, err, output)
	}
	return output
}

func loweringOverlay(t *testing.T, wide bool) string {
	t.Helper()
	path := filepath.Join(goRoot(t), "src", "runtime", "string.go")
	original, err := os.ReadFile(path) //nolint:gosec // The path is inside the selected Go toolchain.
	if err != nil {
		t.Fatal(err)
	}
	prologue := "if ddiastProbeGate { return ddiastProbe(a) }"
	probe := "func ddiastProbe(a []string) string { return concatstrings(nil, a) }"
	if wide {
		prologue = "if ddiastProbeGate { return ddiastProbe(buf, a) }"
		probe = "func ddiastProbe(buf *tmpBuf, a []string) string { return concatstrings(buf, a) }"
	}
	const signature = "func concatstrings(buf *tmpBuf, a []string) string {\n"
	if strings.Count(string(original), signature) != 1 {
		t.Fatal("concatstrings signature changed")
	}
	source := strings.Replace(string(original), signature, signature+"\t"+prologue+"\n", 1)
	source += "\nvar ddiastProbeGate bool\n//go:noinline\n" + probe + "\n"
	dir := t.TempDir()
	modified := filepath.Join(dir, "string.go")
	if err := os.WriteFile(modified, []byte(source), 0o600); err != nil { //nolint:gosec // The path is inside a test directory.
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {path: modified}})
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(filename, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	return filename
}

func TestLoweringFramesAndEscapes(t *testing.T) {
	if os.Getenv("DD_IAST_CODEGEN_CHECK") != "1" {
		t.Skip("set DD_IAST_CODEGEN_CHECK=1 to run the code generation checks")
	}
	if !build.Instrumented() {
		t.Fatal("code generation checks require a woven test")
	}
	output, err := toolCommand(context.Background(), "go", "tool", "-n", build.Tool()).CombinedOutput()
	if err != nil {
		t.Fatalf("find tool: %v: %s", err, output)
	}
	tool := strings.TrimSpace(string(output))
	output, err = toolCommand(context.Background(), filepath.Join(goRoot(t), "bin", "go"), "env", "GOMODCACHE").CombinedOutput()
	if err != nil {
		t.Fatalf("find module cache: %v: %s", err, output)
	}
	moduleCache := filepath.Join(t.TempDir(), "modules")
	if err := os.Symlink(strings.TrimSpace(string(output)), moduleCache); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOMODCACHE", moduleCache)
	cache := t.TempDir()
	plainAssembly := buildLowering(t, "go", "linux", "amd64", cache, []string{"-gcflags=runtime=-S"})
	plainEscape := buildLowering(t, "go", "linux", "amd64", cache, loweringEscapeFlags())
	escapeControl := buildLowering(t, "go", "linux", "amd64", cache, append([]string{"-overlay=" + loweringOverlay(t, false)}, loweringEscapeFlags()...))
	if err := compareEscapes(plainEscape, escapeControl); err == nil || !strings.Contains(string(escapeControl), "leaking param: buf") {
		t.Fatalf("escape negative control did not fail: %v", err)
	}
	wide := buildLowering(t, "go", "linux", "amd64", cache, []string{"-overlay=" + loweringOverlay(t, true), "-gcflags=runtime=-S"})
	plainFunctions, err := parseAssembly(plainAssembly)
	if err != nil {
		t.Fatal(err)
	}
	wideFunctions, err := parseAssembly(wide)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkLoweringFrames(plainFunctions, wideFunctions); err == nil || !strings.Contains(err.Error(), "concatstrings frame grew") {
		t.Fatalf("frame negative control did not fail: %v", err)
	}
	for _, tc := range []struct{ name, goos, arch string }{
		{"default_linux_amd64", "linux", "amd64"}, {"default_linux_arm64", "linux", "arm64"}, {"default_darwin_arm64", "darwin", "arm64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plain := buildLowering(t, "go", tc.goos, tc.arch, cache, []string{"-gcflags=runtime=-S"})
			woven := buildLowering(t, tool, tc.goos, tc.arch, cache, []string{"-gcflags=runtime=-S"})
			p, err := parseAssembly(plain)
			if err != nil {
				t.Fatal(err)
			}
			w, err := parseAssembly(woven)
			if err != nil {
				t.Fatal(err)
			}
			if err := checkLoweringFrames(p, w); err != nil {
				t.Fatal(err)
			}
			if err := checkLoweringAssembly(w, tc.arch); err != nil {
				t.Fatal(err)
			}
			plain = buildLowering(t, "go", tc.goos, tc.arch, cache, loweringEscapeFlags())
			woven = buildLowering(t, tool, tc.goos, tc.arch, cache, loweringEscapeFlags())
			if err := compareEscapes(plain, woven); err != nil {
				t.Fatal(err)
			}
		})
	}
}
