// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
)

var updateAllocations = flag.Bool("update-allocations", false, "write the allocation goldens of all the hooks; the build must not be instrumented")

// allocationGroups lists every group of call shapes of the hooked functions. Each group has 1 golden for each Go
// minor, with the heap allocations of 1 call in a build with no instrumentation. A change that adds hooks adds
// its call shapes to a group, or adds 1 group here.
var allocationGroups = []struct {
	name    string
	measure func() string
	// present reports whether the build has the hooks of the group. Nil is for hooks that each build has.
	present func() bool
}{
	{name: "fmt", measure: fmtAllocations},
	{name: "strings-bytes", measure: textAllocations},
	{name: "strconv-url", measure: transformAllocations},
	{name: "runtime-sources", measure: sourceAllocations},
	// The 2 implementations of encoding/json do not allocate the same: each one has its goldens.
	{name: "json", measure: jsonAllocations, present: firstJSON},
	{name: "json-v2", measure: jsonAllocations, present: func() bool { return !firstJSON() }},
}

var (
	allocationRunesValue = []rune(allocationRunes)
	allocationForm       = formBody(formPart{name: "a", content: allocationText}, formPart{name: "b", content: allocationMixed}, formPart{name: "upload", file: "a.txt", content: allocationText})
	allocationRequest    = "POST /users/7?id=" + url.QueryEscape(allocationMixed) + " HTTP/1.1\r\nHost: localhost\r\nCookie: sid=cookie; other=x\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 20\r\n\r\nname=value&other=xyz"
)

//go:noinline
func concatenated(a, b string) string { return a + "|" + b }

//go:noinline
func runesOf(s string) []rune { return []rune(s) }

//go:noinline
func grown(b []byte) []byte { return append(b, '!') }

// sourceAllocations returns 1 line for each call shape of the operations that have a runtime hook, of
// io.ReadAll, and of the request sources, with the number of heap allocations of 1 call.
func sourceAllocations() string {
	request := func() *http.Request {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(allocationRequest)))
		if err != nil {
			panic(err)
		}
		return r
	}
	shapes := []struct {
		name string
		call func() int
	}{
		{"string concatenation", func() int { return len(concatenated(allocationText, allocationMixed)) }},
		{"bytes to string", func() int { return len(string(allocationBytes)) + len(concatenated(string(allocationBytes), "")) }},
		{"string to bytes", func() int { return len(grown([]byte(allocationText))) }},
		{"string to runes", func() int { return len(runesOf(allocationRunes)) }},
		{"runes to string", func() int { return len(concatenated(string(allocationRunesValue), "")) }},
		{"append with growth", func() int { return len(grown(allocationBytes[:len(allocationBytes):len(allocationBytes)])) }},
		{"io.ReadAll, 1 chunk", func() int {
			data, _ := io.ReadAll(strings.NewReader(allocationText))
			return len(data)
		}},
		{"io.ReadAll, several chunks", func() int {
			data, _ := io.ReadAll(bytes.NewReader(allocationForm))
			more, _ := io.ReadAll(io.MultiReader(bytes.NewReader(allocationForm), bytes.NewReader(allocationForm), bytes.NewReader(allocationForm)))
			return len(data) + len(more)
		}},
		{"multipart ReadForm", func() int {
			form, err := multipart.NewReader(bytes.NewReader(allocationForm), formBoundary).ReadForm(1 << 20)
			if err != nil {
				panic(err)
			}
			return len(form.Value) + len(form.File)
		}},
		{"request body", func() int {
			var buffer [64]byte
			n, _ := request().Body.Read(buffer[:])
			return n
		}},
		{"FormValue and PostFormValue", func() int {
			r := request()
			return len(r.FormValue("id")) + len(r.PostFormValue("name")) + len(r.FormValue("other"))
		}},
		{"cookies", func() int {
			r := request()
			cookie, err := r.Cookie("sid")
			if err != nil {
				panic(err)
			}
			return len(cookie.Value) + len(r.Cookies()) + len(r.CookiesNamed("other"))
		}},
		{"PathValue", func() int {
			r := request()
			r.SetPathValue("id", allocationText)
			return len(r.PathValue("id"))
		}},
		{"url.Values.Get", func() int {
			values := url.Values{"id": {allocationText}}
			return len(values.Get("id")) + len(values.Get("none"))
		}},
	}
	var lines strings.Builder
	for _, shape := range shapes {
		allocations := testing.AllocsPerRun(200, func() { allocationSink += shape.call() })
		fmt.Fprintf(&lines, "%s\t%v\n", shape.name, allocations)
	}
	return lines.String()
}

func allocationGolden(group string) (path string, ok bool) {
	for _, minor := range []string{"go1.26", "go1.27"} {
		if strings.HasPrefix(runtime.Version(), minor) {
			return filepath.Join("testdata", group+"-allocations-"+minor+".golden"), true
		}
	}
	return "", false
}

// escapeControl builds the escape program with no tool, and with a function that gives a pointer to a function
// that has no body and no promise that it does not keep the pointer. It returns the output of the compiler.
func escapeControl(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("internal", "fmtprog", "requests.go"))
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path) //nolint:gosec // The path names a file of the test program.
	if err != nil {
		t.Fatal(err)
	}
	const before = "\tvar local [32]byte\n"
	source := strings.Replace(string(original), before, before+"\tvar control [32]byte\n\tescapeControlTarget(unsafe.Pointer(&control))\n", 1)
	source = strings.Replace(source, "import (\n", "import (\n\t\"unsafe\"\n", 1)
	if strings.Count(source, "control") != 2 || !strings.Contains(source, "\"unsafe\"") {
		t.Fatal("the control did not change the program")
	}
	source += "\n//go:linkname escapeControlTarget runtime.noescape\nfunc escapeControlTarget(unsafe.Pointer) unsafe.Pointer\n"
	dir := t.TempDir()
	changed := filepath.Join(dir, "requests.go")
	if err := os.WriteFile(changed, []byte(source), 0o600); err != nil { //nolint:gosec // The path is inside the test directory.
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {path: changed}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "overlay.json"), overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	// The program is not linked: the linker refuses the reference to the function of the runtime.
	cmd := exec.CommandContext(ctx, "go", "build", "-overlay="+filepath.Join(dir, "overlay.json"), "-gcflags="+escapeProgram+"=-m -m", "-o", os.DevNull, "-ldflags=-checklinkname=0", escapeProgram) //nolint:gosec // The arguments are fixed.
	cmd.Env = append(os.Environ(), "GOFLAGS=")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build of the control: %v\n%s", err, output)
	}
	return string(output)
}

// TestNoExtraAllocationsWhenOff checks that the hooks add no heap allocation to a call that has no tainted
// input. It has 2 parts.
//
// The first part counts the heap allocations of each call shape of each hooked function, with taint tracking
// off, armed (on, and not used yet) and live, and for the live state also in a request. The counts must be the
// counts of a build with no instrumentation.
//
// The second part compares the escape decisions of the compiler for the hooked packages, and for a program
// that calls them, with and without the hooks: a value that goes to the heap only with the hooks allocates in
// every call. A new decision must be in testdata/approved-escapes.txt. A control checks that the comparison
// finds a pointer that a hook gives to a function that can keep it.
func TestNoExtraAllocationsWhenOff(t *testing.T) {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if (setting.Key == "-race" || setting.Key == "-asan" || setting.Key == "-msan") && setting.Value == "true" {
				t.Skip("a sanitizer changes the allocations")
			}
		}
	}
	if _, ok := allocationGolden(""); !ok {
		t.Skipf("no allocation numbers for %s", runtime.Version())
	}
	compare := func(t *testing.T, state string) {
		t.Helper()
		for _, group := range allocationGroups {
			if group.present != nil && !group.present() {
				continue
			}
			path, _ := allocationGolden(group.name)
			want, err := os.ReadFile(path) //nolint:gosec // The path is derived from a fixed Go version list.
			if err != nil {
				t.Fatal(err)
			}
			if got := group.measure(); got != string(want) {
				t.Errorf("%s, %s: allocations for each call:\n%swant:\n%s", state, group.name, got, want)
			}
		}
	}
	if !build.Instrumented() {
		if *updateAllocations {
			for _, group := range allocationGroups {
				if group.present != nil && !group.present() {
					continue
				}
				path, _ := allocationGolden(group.name)
				if err := os.WriteFile(path, []byte(group.measure()), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		compare(t, "no instrumentation")
		return
	}
	const stateEnv = "ALLOCATION_TEST_STATE"
	if os.Getenv("PROPAGATION_TEST_CHILD") == "" {
		if heapranges.Enabled() {
			t.Fatal("taint tracking is on")
		}
		t.Run("off", func(t *testing.T) { compare(t, "taint tracking off") })
		t.Run("escapes", checkEscapes)
		// Each state has its own process: taint tracking never goes back from a state to an earlier one.
		for _, state := range []string{"armed", "live"} {
			t.Setenv(stateEnv, state)
			runChild(t)
		}
		return
	}
	runChild(t)
	// The gate is 0 when taint tracking is armed (on, and not used yet), and 1 when it is live.
	const armed, live = 0, 1
	if os.Getenv(stateEnv) == "armed" {
		// The self-tests of the hooks used taint tracking when the process started: the test puts the gate back.
		testcontrol.SetGate(armed)
		compare(t, "armed")
		if got := testcontrol.Gate(); got != armed {
			t.Errorf("armed: clean calls moved the gate to %d", got)
		}
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	// The labels of a request make taint tracking live.
	_, _, finish := sampledRequest(t)
	finish()
	if got := testcontrol.Gate(); got != live {
		t.Fatalf("the gate is %d after a request", got)
	}
	compare(t, "live")
	// A goroutine that has a request owner takes more paths of the hooks.
	_, _, finish = sampledRequest(t)
	defer finish()
	compare(t, "live, in a request")
	if got := testcontrol.Gate(); got != live {
		t.Errorf("live: clean calls moved the gate to %d", got)
	}
}

// checkEscapes is the second part of TestNoExtraAllocationsWhenOff.
func checkEscapes(t *testing.T) {
	if testing.Short() {
		t.Skip("the check builds the standard library 2 times")
	}
	approved := approvedEscapes(t)
	plainOutput, wovenOutput := buildEscapeProgram(t, ""), buildEscapeProgram(t, build.Tool())
	hooks := []string{
		"__dd_iast_fmt_free", "__dd_iast_strings_write_string", "__dd_iast_bytes_write_string", "__dd_iast_strconv_appended", "__dd_iast_url_escaped", "__dd_iast_bufio_fill", "__dd_iast_reader_read_at",
		"__dd_iast_readall", "__dd_iast_multipart_read_form", "__dd_iast_request_parameter", "__dd_iast_query_value",
	}
	if firstJSON() {
		hooks = append(hooks, "__dd_iast_json_refill", "__dd_iast_json_literal_store", "__dd_iast_json_unquote_bytes", "__dd_iast_json_value_quoted", "__dd_iast_json_before_unmarshal")
	} else {
		// The other hooks of the second implementation are in packages that hookedPackages does not have.
		hooks = append(hooks, "__dd_iast_json_decode")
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
		t.Errorf("the hooks add %d heap escapes that testdata/approved-escapes.txt does not list:\n%s", len(added), strings.Join(added, "\n"))
	}
	if missing := weakerSummaries(plain, woven); len(missing) != 0 {
		t.Errorf("the hooks hide %d parameter summaries of the build with no instrumentation:\n%s", len(missing), strings.Join(missing, "\n"))
	}
	// The control has only the decisions of the program: the other packages keep the decisions of the build with
	// no tool.
	control, err := escapeDecisions(escapeControl(t), escapeProgram)
	if err != nil {
		t.Fatal(err)
	}
	for key, count := range plain {
		if file, _, _ := strings.Cut(key, ": "); !slices.Contains(programFiles, file) {
			control[key] = count
		}
	}
	added := newEscapes(plain, control, approved)
	if len(added) != 1 || added[0] != "requests.go: moved to heap: control" {
		t.Fatalf("a pointer that a function with no body can keep gives the new escapes %q, want the control", added)
	}
}
