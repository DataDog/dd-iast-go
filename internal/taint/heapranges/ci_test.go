// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func workflowRun(t *testing.T, workflow, step, end string) string {
	t.Helper()
	_, rest, ok := strings.Cut(workflow, "      - name: "+step+"\n")
	if !ok {
		t.Fatalf("step %q not found", step)
	}
	_, rest, ok = strings.Cut(rest, "        run: |\n")
	if !ok {
		t.Fatalf("run script not found for %q", step)
	}
	if end != "" {
		rest, _, ok = strings.Cut(rest, end)
		if !ok {
			t.Fatalf("end of %q not found", step)
		}
	}
	var lines []string
	for _, line := range strings.Split(rest, "\n") {
		if strings.TrimSpace(line) != "" && !strings.HasPrefix(line, "          ") {
			break
		}
		lines = append(lines, strings.TrimPrefix(line, "          "))
	}
	return strings.Join(lines, "\n")
}

func TestHeaprangesKnobDependency(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "consumer.go")
	if err := os.WriteFile(source, []byte("package saturation\nimport _ \"github.com/DataDog/dd-iast-go/internal/taint/heapranges\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "internal", "spans", "regression", "saturation", "zz_heapranges_dependency.go")
	data, err := json.Marshal(map[string]map[string]string{"Replace": {target: source}})
	if err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlay, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, pkg := range []string{"./internal/taint/heapranges", "./internal/spans/regression/saturation"} {
		t.Run(pkg, func(t *testing.T) {
			cmd := testCommand("go", "list", "-overlay="+overlay, "-deps", "-test", pkg)
			cmd.Dir = root
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("list dependencies: %v: %s", err, out)
			}
			const dependency = "github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
			for _, line := range strings.Split(string(out), "\n") {
				if line == dependency {
					return
				}
			}
			t.Fatalf("%s is missing from dependencies", dependency)
		})
	}
}

func TestFreegcWorkflowToolchain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("workflow uses a Unix shell")
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(data)
	build := workflowRun(t, workflow, "Build experiment compiler", "")
	verify := workflowRun(t, workflow, "Run reuse tests", "          pattern=")
	for _, tc := range []struct {
		name   string
		parent bool
	}{{"normal", false}, {"parent_component", true}} {
		t.Run(tc.name, func(t *testing.T) {
			temp := t.TempDir()
			if tc.parent {
				temp += string(os.PathSeparator) + "child" + string(os.PathSeparator) + ".."
			}
			testFreegcWorkflowToolchain(t, build, verify, temp)
		})
	}
}

func testFreegcWorkflowToolchain(t *testing.T, build, verify, temp string) {
	t.Helper()
	dir := filepath.Clean(temp)
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o750); err != nil {
		t.Fatal(err)
	}
	stub := `#!/bin/bash
set -eu
mkdir -p "$1/go/bin" "$1/go/pkg/tool/test"
printf '%s\n' '#!/bin/bash' 'case "$*" in "env GOROOT") echo "$GOROOT";; "env GOTOOLDIR") echo "$GOROOT/pkg/tool/test";; "tool -n compile") echo "$GOROOT/pkg/tool/test/compile";; *) exit 1;; esac' > "$1/go/bin/go"
chmod +x "$1/go/bin/go"
touch "$1/go/pkg/tool/test/compile"
chmod +x "$1/go/pkg/tool/test/compile"
printf '%s\n' "$1/go"
`
	if err := os.WriteFile(filepath.Join(dir, "scripts", "freegc-toolchain.sh"), []byte(stub), 0o700); err != nil { //nolint:gosec // The workflow executes this temporary test stub.
		t.Fatal(err)
	}
	pathFile, envFile := filepath.Join(dir, "path"), filepath.Join(dir, "env")
	cmd := testCommand("bash", "-e", "-c", build)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "RUNNER_TEMP="+dir, "GITHUB_PATH="+pathFile, "GITHUB_ENV="+envFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build step: %v: %s", err, out)
	}
	rootDir, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rootDir.Close() }()
	path, err := rootDir.ReadFile("path")
	if err != nil {
		t.Fatal(err)
	}
	env, err := rootDir.ReadFile("env")
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "freegc-go", "go")
	if strings.TrimSpace(string(path)) != filepath.Join(root, "bin") || !strings.Contains(string(env), "GOROOT="+root+"\n") {
		t.Fatalf("wrong toolchain path: PATH=%q ENV=%q", path, env)
	}
	for _, tc := range []struct {
		root   string
		wantOK bool
	}{{root, true}, {filepath.Dir(root), false}} {
		cmd := testCommand("bash", "-e", "-c", verify)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PATH="+strings.TrimSpace(string(path))+":"+os.Getenv("PATH"), "GOROOT="+tc.root, "GOEXPERIMENT=runtimefreegc")
		out, err := cmd.CombinedOutput()
		if (err == nil) != tc.wantOK {
			t.Fatalf("verify GOROOT %q: %v: %s", tc.root, err, out)
		}
	}
}
