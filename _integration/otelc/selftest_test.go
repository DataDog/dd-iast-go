// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bufio"
	"crypto/md5" //nolint:gosec // Deliberately exercise weak hash detection.
	"fmt"
	"net/http"
	"net/http/httptest"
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
	serverspan "github.com/DataDog/dd-trace-go/v2/instrumentation/httptrace"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/testcontrol"
	"github.com/DataDog/dd-iast-go/internal/testutil/nestedbuild"
)

const missingHookEnv = "IAST_SELF_TEST_MISSING_HOOK"

// missingHook is a build of this module with a rule that does not match its function, as when a tool skips a
// rule with no error.
type missingHook struct {
	name string
	// rules is the directory of the rule files, from the root of the dd-iast-go module.
	rules string
	// orchestrion and otelc are the text that starts the rule in the file of each tool, and function is the
	// function that the rule hooks.
	orchestrion, otelc, function string
	// logged is the log line that names the hook.
	logged string
	// trackingOn is true when only the wrappers of 1 package are off, and false when taint tracking is off.
	trackingOn bool
	// wrappers are the packages whose wrappers are off, when trackingOn is true.
	wrappers []string
	// also is a second rule of the same directory that the build does not have. Each build of the module takes
	// minutes: the hooks of 2 packages whose self-tests are separate share 1 build.
	also *missingHook
}

var missingHooks = []missingHook{
	{name: "runtime-lowering", rules: "internal/taint/heapranges", orchestrion: "id: heap.lowering.concatstrings", otelc: "lowering_concatstrings:",
		function: "concatstrings", logged: "heap taint tracking: off (lowering probe: concat)"},
	{name: "fmt-wrapper", rules: "instrumentation/stdlib", orchestrion: "id: fmt-buffer-write-string", otelc: "fmt_buffer_write_string:",
		function: "writeString", logged: "fmt taint propagation disabled: self-test: the hook of (*buffer).writeString does not work", trackingOn: true, wrappers: []string{"fmt", "bufio"},
		also: &missingHook{orchestrion: "id: bufio-reader-fill", otelc: "bufio_reader_fill:", function: "fill",
			logged: "bufio taint propagation disabled: self-test: the hook of (*bufio.Reader).fill does not work"}},
	{name: "fmt-printer-free", rules: "instrumentation/stdlib", orchestrion: "id: fmt-printer-free", otelc: "fmt_printer_free:",
		function: "free", logged: "fmt taint propagation disabled: self-test: the hook of (*pp).free does not work", trackingOn: true, wrappers: []string{"fmt"}},
	{name: "sink", rules: "iast/injection/sql", orchestrion: "id: sql-DB-ExecContext", otelc: "sql_db_execcontext:",
		function: "ExecContext", logged: "heap taint tracking stopped: sink probe: DB.ExecContext"},
	{name: "server-wrapper", rules: "instrumentation/httptrace", orchestrion: "id: request-owner-before-handle", otelc: "owner_before_handle:",
		function: "BeforeHandle", logged: "heap taint tracking stopped: missing server wrapper: BeforeHandle"},
}

// TestHooksInstalledSelfTest builds this module again, 1 time for each kind of hook, with the rule of 1 hook
// removed. The package of the hook is still instrumented, so only the checks at start (or at the first server
// span) can find that the hook is missing. They must find it, say it in 1 log line, and turn off taint tracking
// or the wrapper. The application must still answer, and the other detections must still work.
func TestHooksInstalledSelfTest(t *testing.T) {
	if !build.Instrumented() {
		t.Fatal("this binary was not built with otelc or Orchestrion")
	}
	if name := os.Getenv(missingHookEnv); name != "" {
		for _, hook := range missingHooks {
			if hook.name == name {
				checkMissingHook(t, hook)
				return
			}
		}
		t.Fatalf("unknown hook %q", name)
	}
	if info, _ := debug.ReadBuildInfo(); info == nil || !supportsHeapTracking(runtime.GOOS, runtime.GOARCH, info.Settings) {
		t.Skip("taint tracking is not supported in this build")
	}
	if testing.Short() {
		t.Skip("each hook needs a build of the module")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	tool := build.Tool()
	for _, hook := range missingHooks {
		t.Run(hook.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for _, name := range []string{"iast", "instrumentation", "internal", "taint", filepath.Join("_integration", "otelc")} {
				if err := os.CopyFS(filepath.Join(dir, name), os.DirFS(filepath.Join(root, name))); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"go.mod", "go.sum", "doc.go", "orchestrion.tool.go", "otel.instrumentation.go"} {
				data, err := os.ReadFile(filepath.Join(root, name)) //nolint:gosec // The names are fixed test inputs.
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil { //nolint:gosec // The directory and the names are controlled by the test.
					t.Fatal(err)
				}
			}
			removed := []missingHook{hook}
			if hook.also != nil {
				removed = append(removed, *hook.also)
			}
			for _, missing := range removed {
				file, rule, field := "orchestrion.yml", missing.orchestrion, "- name: "
				if tool == build.ToolOtelc {
					file, rule, field = "otelc.yml", missing.otelc, "func: "
				}
				path := filepath.Join(dir, hook.rules, file)
				data, err := os.ReadFile(path) //nolint:gosec // The rules are in the test directory.
				if err != nil {
					t.Fatal(err)
				}
				before, after, found := strings.Cut(string(data), rule)
				if !found || !strings.Contains(after, field+missing.function+"\n") {
					t.Fatalf("the rule %q of %s is not in %s", rule, missing.function, path)
				}
				after = strings.Replace(after, field+missing.function+"\n", field+"missing"+missing.function+"\n", 1)
				if err := os.WriteFile(path, []byte(before+rule+after), 0o600); err != nil { //nolint:gosec // The rules are in the test directory.
					t.Fatal(err)
				}
			}

			cmd := exec.Command("go", "tool", tool, "go", "test", "-count=1", "-v", "-run=^TestHooksInstalledSelfTest$", ".") //nolint:gosec // The tool name is one of 2 constants.
			cmd.Dir = filepath.Join(dir, "_integration", "otelc")
			// otelc gives the state of its build to the test process in OTELC_ variables (its session, its build flags
			// such as -race, its locks). The nested build is another build: with these variables, otelc prepares it
			// for the flags of the outer build, and the link step then finds packages of 2 different builds.
			environment := slices.DeleteFunc(os.Environ(), func(entry string) bool { return strings.HasPrefix(entry, "OTELC_") })
			cmd.Env = append(environment, missingHookEnv+"="+hook.name,
				"DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100", "DD_IAST_REDACTION_ENABLED=false",
				"DD_TRACE_STARTUP_LOGS=false", "DD_INSTRUMENTATION_TELEMETRY_ENABLED=false", "DD_REMOTE_CONFIGURATION_ENABLED=false")
			if tool == build.ToolOtelc {
				// A build with other rules must not use the build cache or the work directory of this build.
				cmd.Env = append(cmd.Env, "GOCACHE="+filepath.Join(dir, "cache"), "OTELC_WORK_DIR="+filepath.Join(dir, "otelc-work"))
				if err := os.MkdirAll(filepath.Join(dir, "otelc-work"), 0o750); err != nil {
					t.Fatal(err)
				}
			}
			out, err := nestedbuild.CombinedOutput(t, "self-test with no hook of "+hook.function, 20*time.Minute, cmd)
			if err != nil || !strings.Contains(string(out), "--- PASS: TestHooksInstalledSelfTest ") {
				t.Fatalf("the build with no hook of %s did not pass: %v\n%s", hook.function, err, out)
			}
			for _, missing := range removed {
				if count := strings.Count(string(out), missing.logged); count != 1 {
					t.Fatalf("%d log lines have %q:\n%s", count, missing.logged, out)
				}
			}
		})
	}
}

// checkMissingHook runs in the build that has no hook in 1 function.
func checkMissingHook(t *testing.T, hook missingHook) {
	t.Helper()
	const v = reportQueryValue
	if hook.name == "fmt-printer-free" {
		checkSelfTestPrinterIsClean(t)
	}
	db := sourcesDB(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/{build}", func(w http.ResponseWriter, r *http.Request) {
		tagCase(r, r.Header.Get("X-Case"))
		_ = md5.Sum([]byte("weak")) //nolint:gosec // Deliberately exercise weak hash detection.
		value := r.URL.Query().Get("v")
		switch r.PathValue("build") {
		case "fmt":
			value = fmt.Sprintf("%s;", value)
		case "bufio":
			// The copy of a strings.Reader labels the buffer of the bufio.Reader, and the bufio.Reader copies it.
			copied := make([]byte, len(value))
			n, _ := bufio.NewReader(strings.NewReader(value)).Read(copied)
			value = string(copied[:n])
		}
		runQuery(r.Context(), db, value)
		_, _ = w.Write([]byte("answer"))
	})
	if hook.name == "server-wrapper" {
		// The other server wrapper runs first, as in an application that has 2 integrations. Then a server span
		// of the integration that has no wrapper finishes.
		mock := mocktracer.Start()
		r := httptest.NewRequest(http.MethodGet, "http://example.test/path", nil)
		_, _, finish := serverspan.StartRequestSpan(r)
		finish(http.StatusOK, nil)
		_, _, finishServer, _ := serverspan.BeforeHandle(nil, httptest.NewRecorder(), r)
		finishServer()
		mock.Stop()
	}
	a := startAgent(t, true)
	var names []string
	for _, tr := range transports(t, mux) {
		for _, how := range []string{"concatenation", "fmt", "bufio"} {
			name := tr.name + "/" + how
			if body := tr.do(t, request{method: http.MethodGet, target: "/" + how + "?v=" + v, headers: map[string]string{"X-Case": name}}); body != "answer" {
				t.Errorf("%s: the application answered %q", name, body)
			}
			names = append(names, name)
		}
	}
	// The probe of the command sink relies on this: a command with no path starts no process.
	if probe := (&exec.Cmd{}); probe.Start() == nil || probe.Process != nil {
		t.Error("a command with no path started a process")
	}
	sent := a.finishedSpans(t)
	if heapranges.Enabled() != hook.trackingOn {
		t.Fatalf("taint tracking is on: %v", heapranges.Enabled())
	}
	// Only the wrappers of a package that has a missing hook are off.
	if hook.trackingOn && (testcontrol.FmtReady() == slices.Contains(hook.wrappers, "fmt") || testcontrol.ReadersReady() == slices.Contains(hook.wrappers, "bufio")) {
		t.Fatalf("the wrappers of %v are off: the fmt wrappers are on: %v, the reader wrappers are on: %v", hook.wrappers, testcontrol.FmtReady(), testcontrol.ReadersReady())
	}
	for _, name := range names {
		span := spanOf(t, sent, name)
		event, _ := span.event(t)
		if findings := findingsOf(event, constants.VulnerabilityTypeWeakHash); len(findings) != 1 {
			t.Errorf("%s: %d weak hash findings, want 1", name, len(findings))
		}
		// A wrapper that is off gives the text of the original function, with no range.
		_, how, _ := strings.Cut(name, "/")
		if !hook.trackingOn || slices.Contains(hook.wrappers, how) {
			checkNoFinding(t, name, span, constants.VulnerabilityTypeSqlInjection)
			continue
		}
		text := v
		if how == "fmt" {
			text += ";"
		}
		checkFinding(t, name, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+text+querySuffix,
			taintedPart{value: v, origin: constants.OriginHttpRequestParameter, name: "v", source: v})
	}
}

// checkSelfTestPrinterIsClean runs the self-test of the fmt hooks again, in a build where the hook that clears a
// printer is missing. The self-test formats a labelled value, and its printer goes back to the pool of fmt. The
// next formats of this goroutine get that printer: their clean text must have no range.
func checkSelfTestPrinterIsClean(t *testing.T) {
	t.Helper()
	// The pool of fmt gives the same printer again only on the same thread, and before a garbage collection.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	// The self-test runs alone here: the log line of the start checks is a format too, and it would take the
	// printer first.
	if hook := testcontrol.ProbeFmt(); hook != "(*pp).free" || testcontrol.FmtReady() {
		t.Fatalf("the self-test names the hook %q, and the fmt hooks are on: %v", hook, testcontrol.FmtReady())
	}
	// Each text is shorter than the text of the self-test: a longer one makes fmt take a new buffer.
	for _, clean := range []string{fmt.Sprint([]int{}, struct{}{}, []int{}, [0]bool{}), fmt.Sprintf("%040d", 7), fmt.Sprintf("%080d", 8)} {
		if ranges := rangesOfString(clean); len(ranges) != 0 {
			t.Errorf("%q from the printer of the self-test has the ranges %+v", clean, ranges)
		}
	}
}
