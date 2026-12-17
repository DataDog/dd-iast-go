// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package ownertest

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/ext"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
	"github.com/DataDog/dd-trace-go/v2/instrumentation/httptrace"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/testutil/nestedbuild"
)

func TestMissingWrapperBuild(t *testing.T) {
	if !build.Instrumented() || build.Tool() != build.ToolOrchestrion {
		t.Skip("Orchestrion configuration test")
	}
	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, missing := range []string{"BeforeHandle", "StartRequestSpan"} {
		t.Run(missing, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{"iast", "instrumentation", "internal", "taint"} {
				if err := os.CopyFS(filepath.Join(dir, name), os.DirFS(filepath.Join(root, name))); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"go.mod", "go.sum", "orchestrion.tool.go", "otel.instrumentation.go"} {
				data, err := os.ReadFile(filepath.Join(root, name)) //nolint:gosec // The names are fixed test inputs.
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil { //nolint:gosec // The directory and names are controlled by the test.
					t.Fatal(err)
				}
			}
			rules := filepath.Join(dir, "instrumentation", "httptrace", "orchestrion.yml")
			data, err := os.ReadFile(rules) //nolint:gosec // The rules are in the test directory.
			if err != nil {
				t.Fatal(err)
			}
			match := "- name: " + missing
			if strings.Count(string(data), match) != 1 {
				t.Fatal("wrapper join point was not found exactly once")
			}
			data = []byte(strings.Replace(string(data), match, "- name: missing"+missing, 1))
			if err := os.WriteFile(rules, data, 0o600); err != nil { //nolint:gosec // The rules are in the test directory.
				t.Fatal(err)
			}
			cmd := exec.Command("go", "tool", "orchestrion", "go", "test", "-count=1", "-run=^TestMissingWrapperBuildChild$", "./internal/taint/owner/ownertest")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "OWNER_MISSING_HOOK="+missing, "DD_IAST_EXPECTED_BUILD_TOOL=orchestrion", "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100")
			if out, err := nestedbuild.CombinedOutput(t, "ownertest without "+missing, 30*time.Minute, cmd); err != nil {
				t.Fatalf("build or test failed: %v\n%s", err, out)
			}
		})
	}
}

func TestMissingWrapperBuildChild(t *testing.T) {
	missing := os.Getenv("OWNER_MISSING_HOOK")
	if missing == "" {
		t.Skip("only runs in the isolated build")
	}
	if !build.Instrumented() {
		t.Fatal("isolated build was not instrumented")
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	r := httptest.NewRequest("GET", "http://example.test/path", nil)
	if missing == "BeforeHandle" {
		_, _, finish := httptrace.StartRequestSpan(r)
		if heapranges.GoroutineOwner() == heapranges.NoOwner {
			t.Fatal("remaining StartRequestSpan wrapper did not run")
		}
		finish(200, nil)
		_, _, finishServer, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), r)
		finishServer()
	} else {
		_, _, finish, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), r)
		if heapranges.GoroutineOwner() == heapranges.NoOwner {
			t.Fatal("remaining BeforeHandle wrapper did not run")
		}
		finish()
		_, _, finishServer := httptrace.StartRequestSpan(r, tracer.Tag(ext.Component, "go-chi/chi.v5"), tracer.Tag(ext.SpanKind, ext.SpanKindServer))
		finishServer(200, nil)
	}
	if heapranges.Enabled() {
		t.Fatal("missing wrapper did not disable tracking")
	}
}
