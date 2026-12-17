// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/testutil/nestedbuild"
)

const escapeProgram = "github.com/DataDog/dd-iast-go/internal/taint/propagation/propagationtest/internal/fmtprog"

// hookedPackages are the standard library packages that the hooks change. A change that adds hooks to a
// package adds the package here, and calls its hooked functions in the program.
var hookedPackages = []string{"fmt", "strings", "bytes", "strconv", "net/url", "bufio", "encoding/json", "io", "mime/multipart", "net/http"}

// programFiles are the files of the program.
var programFiles = []string{"main.go", "text.go", "json.go", "requests.go"}

// resultName is the name of a result in a message of the compiler. A tool can give a name to a result that has
// none in the source.
var resultName = regexp.MustCompile(`to result \S+`)

var decisionLine = regexp.MustCompile(`^(.+?):\d+(?::\d+)?: (.+)$`)

// escapeDecisions returns the decisions of the compiler that can add a heap allocation, for the named packages
// of a build output: a value that escapes or moves to the heap, and a parameter that leaks. A key is the source
// file and the message, with no line number, because the hooks move the lines. The value is the number of times
// that the compiler printed it.
func escapeDecisions(output string, packages ...string) (map[string]int, error) {
	decisions := map[string]int{}
	seen := map[string]bool{}
	current := ""
	for _, line := range strings.Split(output, "\n") {
		if name, found := strings.CutPrefix(line, "# "); found {
			current = strings.Fields(name)[0]
			seen[current] = true
			continue
		}
		match := decisionLine.FindStringSubmatch(line)
		// With 2 -m flags the compiler also explains each decision, on lines that start with a space or end with a
		// colon.
		if match == nil || !seen[current] || strings.HasPrefix(line, " ") || strings.HasSuffix(line, ":") {
			continue
		}
		wanted := false
		for _, pkg := range packages {
			wanted = wanted || current == pkg
		}
		message := match[2]
		allocates := strings.Contains(message, "escapes to heap") || strings.HasPrefix(message, "moved to heap") || strings.HasPrefix(message, "leaking param")
		if !wanted || !allocates {
			continue
		}
		file := filepath.Base(match[1])
		// A tool also adds code to a main package, for example to start a tracer: only the file of the program
		// counts there.
		if !slices.Contains(hookedPackages, current) && !slices.Contains(programFiles, file) {
			continue
		}
		decisions[file+": "+resultName.ReplaceAllString(message, "to result")]++
	}
	for _, pkg := range packages {
		if !seen[pkg] {
			return nil, fmt.Errorf("the build output has no decision for %s", pkg)
		}
	}
	return decisions, nil
}

// newEscapes returns the decisions of the woven build that the plain build does not have, and that are not
// approved. In the code that the tool adds, only a value that goes to the heap counts: the parameters of the
// added functions are new by nature, and a parameter that leaks there shows in the functions of fmt that call it.
func newEscapes(plain, woven map[string]int, approved map[string]bool) []string {
	plainFiles := map[string]bool{}
	for key := range plain {
		file, _, _ := strings.Cut(key, ": ")
		plainFiles[file] = true
	}
	var added []string
	for key, count := range woven {
		file, message, _ := strings.Cut(key, ": ")
		if count <= plain[key] || approved[key] || (!plainFiles[file] && strings.HasPrefix(message, "leaking param")) {
			continue
		}
		added = append(added, key)
	}
	sort.Strings(added)
	return added
}

// weakerSummaries returns the decisions about a parameter of a hooked package that the plain build has, and that
// the woven build has fewer times. A hook that hides from the compiler where a parameter goes (for example a
// result that can be the input) makes a caller keep a value in a stack frame that the result outlives.
func weakerSummaries(plain, woven map[string]int) []string {
	var missing []string
	for key, count := range plain {
		file, message, _ := strings.Cut(key, ": ")
		if slices.Contains(programFiles, file) || !strings.HasPrefix(message, "leaking param") || woven[key] >= count {
			continue
		}
		missing = append(missing, key)
	}
	sort.Strings(missing)
	return missing
}

// aliasHooks are the hooks that call their original function through a declaration with no body: the compiler
// knows what they do with their input only from their own code.
var aliasHooks = []string{"__dd_iast_strings_to_upper", "__dd_iast_strings_to_lower", "__dd_iast_strings_map"}

// hiddenAliases returns the hooks of aliasHooks for which the compiler does not record that the input s can be
// the result.
func hiddenAliases(output string) []string {
	var hidden []string
	for _, hook := range aliasHooks {
		if !regexp.MustCompile(`parameter s leaks to [^{ ]\S* for ` + hook + ` with derefs=0`).MatchString(output) {
			hidden = append(hidden, hook)
		}
	}
	return hidden
}

func TestEscapeComparisonFindsNewEscapes(t *testing.T) {
	plain := "# fmt\n/go/src/fmt/print.go:103:25: leaking param content: b\n/go/src/fmt/print.go:103:34: p does not escape\n/go/src/fmt/print.go:104:13: append escapes to heap\n" +
		"/go/src/fmt/print.go:211:13: append escapes to heap\n# example.com/program\n./main.go:5:6: moved to heap: x\n"
	woven := "# fmt\n/work/fmt/print.go:103:25: leaking param content: b\n/work/fmt/print.go:103:34: p does not escape\n/work/fmt/print.go:107:13: append escapes to heap\n" +
		"/work/fmt/<generated>:36: leaking param content: b\n# example.com/program\n./main.go:5:6: moved to heap: x\n"
	decide := func(output string) map[string]int {
		t.Helper()
		decisions, err := escapeDecisions(output, "fmt", "example.com/program")
		if err != nil {
			t.Fatal(err)
		}
		return decisions
	}
	if added := newEscapes(decide(plain), decide(woven), nil); len(added) != 0 {
		t.Fatalf("equal decisions give the new escapes %v", added)
	}
	for _, line := range []string{
		"/work/fmt/print.go:103:34: leaking param: p\n",
		"/work/fmt/print.go:300:2: moved to heap: buf\n",
		"/work/fmt/<generated>:40: p escapes to heap\n",
		"/work/fmt/print.go:104:13: append escapes to heap\n/work/fmt/print.go:105:13: append escapes to heap\n",
	} {
		changed := strings.Replace(woven, "# example.com/program\n", line+"# example.com/program\n", 1)
		added := newEscapes(decide(plain), decide(changed), nil)
		if len(added) != 1 {
			t.Fatalf("%q gives the new escapes %v", line, added)
		}
		if again := newEscapes(decide(plain), decide(changed), map[string]bool{added[0]: true}); len(again) != 0 {
			t.Fatalf("an approved escape is still new: %v", again)
		}
	}
	if added := newEscapes(decide(plain), decide(woven+"./main.go:9:2: text escapes to heap\n"), nil); len(added) != 1 {
		t.Fatalf("an escape in the program gives %v", added)
	}
	if missing := weakerSummaries(decide(plain), decide(woven)); len(missing) != 0 {
		t.Fatalf("equal decisions give the weaker summaries %v", missing)
	}
	// The hook no longer tells that the content of b goes to the heap.
	hidden := strings.Replace(woven, "/work/fmt/print.go:103:25: leaking param content: b\n", "/work/fmt/print.go:103:25: b does not escape\n", 1)
	if missing := weakerSummaries(decide(plain), decide(hidden)); len(missing) != 1 || missing[0] != "print.go: leaking param content: b" {
		t.Fatalf("a missing summary gives %v", missing)
	}
	const summary = "<generated>:73: parameter s leaks to ~r0 for __dd_iast_strings_to_upper with derefs=0:\n" +
		"<generated>:83: parameter s leaks to _unnamedRetVal0 for __dd_iast_strings_to_lower with derefs=0:\n"
	if got := hiddenAliases(summary + "<generated>:93: parameter s leaks to {heap} for __dd_iast_strings_map with derefs=0:\n"); len(got) != 1 || got[0] != "__dd_iast_strings_map" {
		t.Fatalf("a hook that moves its input to the heap gives %v", got)
	}
	if got := hiddenAliases(summary); len(got) != 1 || got[0] != "__dd_iast_strings_map" {
		t.Fatalf("a hook with no summary gives %v", got)
	}
	if _, err := escapeDecisions("# fmt\n", "fmt", "example.com/program"); err == nil {
		t.Fatal("a build output with no decision for the program passed")
	}
}

// buildEscapeProgram builds the program with the escape decisions of the compiler for the hooked packages and
// for the program, and returns the output of the compiler.
func buildEscapeProgram(t *testing.T, tool string) string {
	t.Helper()
	dir := t.TempDir()
	// Orchestrion reads the compiler flags: it accepts neither "-m=2" nor a list of packages in 1 flag.
	args := []string{"build"}
	for _, pkg := range append(slices.Clone(hookedPackages), escapeProgram) {
		args = append(args, "-gcflags="+pkg+"=-m -m")
	}
	args = append(args, "-o", filepath.Join(dir, "program"), escapeProgram)
	cmd := exec.Command("go", args...)
	// Each build has its own cache: the compiler prints its decisions only when it compiles a package.
	cmd.Env = append(os.Environ(), "GOCACHE="+filepath.Join(dir, "cache"), "GOFLAGS=")
	if tool != "" {
		cmd = exec.Command("go", append([]string{"tool", tool, "go"}, args...)...) //nolint:gosec // The tool name is one of 2 constants.
		cmd.Env = append(os.Environ(), "GOCACHE="+filepath.Join(dir, "cache"))
		if tool == build.ToolOtelc {
			cmd.Env = append(cmd.Env, "OTELC_WORK_DIR="+filepath.Join(dir, "otelc"))
			if err := os.MkdirAll(filepath.Join(dir, "otelc"), 0o750); err != nil {
				t.Fatal(err)
			}
		}
	}
	output, err := nestedbuild.CombinedOutput(t, "escape program with "+strconv.Quote(tool), 15*time.Minute, cmd)
	if err != nil {
		t.Fatalf("build with %q: %v\n%s", tool, err, output)
	}
	return string(output)
}

// dropWrapperRepeats removes the decisions that the compiler prints a second time for a method wrapper. The
// compiler makes a pointer method for each value method, and prints the decisions of the value method again
// for it. With no instrumentation, the 2 lines have the same position and the compiler prints 1 line. A tool
// changes the positions, so the build shows the 2 lines: the second line is not a new allocation.
func dropWrapperRepeats(woven map[string]int) {
	for key := range woven {
		file, message, _ := strings.Cut(key, ": ")
		if file != "<autogenerated>" {
			continue
		}
		for other := range woven {
			if otherFile, otherMessage, _ := strings.Cut(other, ": "); otherFile != file && otherMessage == message {
				delete(woven, key)
				break
			}
		}
	}
}

// approvedEscapes returns the escape decisions that testdata/approved-escapes.txt lists.
func approvedEscapes(t *testing.T) map[string]bool {
	t.Helper()
	approved := map[string]bool{}
	list, err := os.ReadFile(filepath.Join("testdata", "approved-escapes.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(list), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			approved[line] = true
		}
	}
	return approved
}

// TestTextWrapperEscapes fails when a hook makes a value of a hooked package, or of a program that calls
// them, go to the heap.
// A value that escapes only with the hooks allocates in every call, also when taint tracking is off.
func TestTextWrapperEscapes(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	if testing.Short() {
		t.Skip("the check builds the standard library 2 times")
	}
	approved := approvedEscapes(t)
	plainOutput, wovenOutput := buildEscapeProgram(t, ""), buildEscapeProgram(t, build.Tool())
	hooks := []string{"__dd_iast_fmt_free", "__dd_iast_strings_write_string", "__dd_iast_bytes_write_string", "__dd_iast_strconv_appended", "__dd_iast_url_escaped", "__dd_iast_bufio_fill", "__dd_iast_reader_read_at"}
	if firstJSON() {
		hooks = append(hooks, "__dd_iast_json_refill", "__dd_iast_json_literal_store", "__dd_iast_json_unquote_bytes", "__dd_iast_json_value_quoted", "__dd_iast_json_before_unmarshal")
	}
	for _, hook := range hooks {
		if !strings.Contains(wovenOutput, hook) {
			t.Fatalf("the instrumented build has no hook %s", hook)
		}
	}
	packages := append(slices.Clone(hookedPackages), escapeProgram)
	plain, err := escapeDecisions(plainOutput, packages...)
	if err != nil {
		t.Fatal(err)
	}
	woven, err := escapeDecisions(wovenOutput, packages...)
	if err != nil {
		t.Fatal(err)
	}
	dropWrapperRepeats(woven)
	if added := newEscapes(plain, woven, approved); len(added) != 0 {
		t.Fatalf("the hooks add %d heap escapes that testdata/approved-escapes.txt does not list:\n%s", len(added), strings.Join(added, "\n"))
	}
	if missing := weakerSummaries(plain, woven); len(missing) != 0 {
		t.Fatalf("the hooks hide %d parameter summaries of the build with no instrumentation:\n%s", len(missing), strings.Join(missing, "\n"))
	}
	if hidden := hiddenAliases(wovenOutput); len(hidden) != 0 {
		t.Fatalf("the compiler does not know that the result of these hooks can be their input: %s", strings.Join(hidden, ", "))
	}
}
