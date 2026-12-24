// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestParseFlags(t *testing.T) {
	tests := []struct {
		name      string
		arguments []string
		want      options
		wantError string
	}{
		{
			name: "defaults",
			want: options{tool: "orchestrion", taint: "off", group: "steady", suite: "overhead", builds: 3, count: 10, benchtime: "500ms", cpu: 1, benchmark: groups[groupSteady].benchmark},
		},
		{
			name: "overrides",
			arguments: []string{
				"-tool=otelc",
				"-taint=sampled-out",
				"-outputdir=results",
				"-count=3",
				"-benchtime=2s",
				"-cpu=4",
				"-bench=Hash/.+",
			},
			want: options{tool: "otelc", taint: "sampled-out", group: "steady", suite: "overhead", builds: 3, outputDir: "results", count: 3, benchtime: "2s", cpu: 4, benchmark: "Hash/.+"},
		},
		{
			name:      "iteration benchtime",
			arguments: []string{"-benchtime=100x"},
			want:      options{tool: "orchestrion", taint: "off", group: "steady", suite: "overhead", builds: 3, count: 10, benchtime: "100x", cpu: 1, benchmark: groups[groupSteady].benchmark},
		},
		{name: "positional argument", arguments: []string{"extra"}, wantError: "unexpected positional arguments"},
		{name: "zero count", arguments: []string{"-count=0"}, wantError: "-count must be a single positive integer"},
		{name: "invalid count", arguments: []string{"-count=many"}, wantError: "-count must be a single positive integer"},
		{name: "zero CPU", arguments: []string{"-cpu=0"}, wantError: "-cpu must be a single positive integer"},
		{name: "CPU list", arguments: []string{"-cpu=1,2"}, wantError: `-cpu must be a single positive integer: "1,2"`},
		{name: "empty benchtime", arguments: []string{"-benchtime="}, wantError: "-benchtime must be a positive duration"},
		{name: "zero duration", arguments: []string{"-benchtime=0s"}, wantError: "-benchtime must be a positive duration"},
		{name: "zero iterations", arguments: []string{"-benchtime=0x"}, wantError: "-benchtime must be a positive duration"},
		{name: "invalid benchtime", arguments: []string{"-benchtime=soon"}, wantError: "-benchtime must be a positive duration"},
		{name: "empty benchmark", arguments: []string{"-bench="}, wantError: "-bench must not be empty"},
		{name: "invalid benchmark", arguments: []string{"-bench=["}, wantError: "invalid -bench expression"},
		{name: "invalid benchmark element", arguments: []string{"-bench=A/*"}, wantError: "invalid -bench expression"},
		{name: "invalid benchmark alternative", arguments: []string{"-bench=[]|[a]"}, wantError: `invalid -bench expression "[]"`},
		{name: "benchmark character class slash", arguments: []string{"-bench=[/]"}, want: options{tool: "orchestrion", taint: "off", group: "steady", suite: "overhead", builds: 3, count: 10, benchtime: "500ms", cpu: 1, benchmark: "[/]"}},
		{name: "benchmark parenthesized slash", arguments: []string{"-bench=(A/B)"}, want: options{tool: "orchestrion", taint: "off", group: "steady", suite: "overhead", builds: 3, count: 10, benchtime: "500ms", cpu: 1, benchmark: "(A/B)"}},
		{name: "benchmark character class pipe", arguments: []string{"-bench=[|]"}, want: options{tool: "orchestrion", taint: "off", group: "steady", suite: "overhead", builds: 3, count: 10, benchtime: "500ms", cpu: 1, benchmark: "[|]"}},
		{name: "benchmark parenthesized pipe", arguments: []string{"-bench=(A|B)"}, want: options{tool: "orchestrion", taint: "off", group: "steady", suite: "overhead", builds: 3, count: 10, benchtime: "500ms", cpu: 1, benchmark: "(A|B)"}},
		{name: "invalid tool", arguments: []string{"-tool=gcc"}, wantError: `-tool must be "orchestrion" or "otelc"`},
		{name: "empty tool", arguments: []string{"-tool="}, wantError: `-tool must be "orchestrion" or "otelc"`},
		{name: "taint on", arguments: []string{"-taint=on"}, want: options{tool: "orchestrion", taint: "on", group: "steady", suite: "overhead", builds: 3, count: 10, benchtime: "2000x", cpu: 1, benchmark: groups[groupSteady].benchmark}},
		{name: "invalid taint", arguments: []string{"-taint=armed"}, wantError: `-taint must be "off", "on" or "sampled-out": "armed"`},
		{name: "empty taint", arguments: []string{"-taint="}, wantError: `-taint must be "off", "on" or "sampled-out"`},
		{name: "memory group", arguments: []string{"-taint=on", "-group=memory"}, want: options{tool: "orchestrion", taint: "on", group: "memory", suite: "overhead", builds: 3, count: 10, benchtime: "50x", cpu: 1, benchmark: "^Benchmark(AllocationChurn|FullGC)$"}},
		{name: "burst group", arguments: []string{"-taint=on", "-group=burst"}, want: options{tool: "orchestrion", taint: "on", group: "burst", suite: "overhead", builds: 3, count: 10, benchtime: "10000x", cpu: 1, benchmark: "^Benchmark(TaintBurst)$"}},
		{name: "explicit selection in a group", arguments: []string{"-taint=on", "-group=memory", "-bench=FullGC", "-benchtime=5x"}, want: options{tool: "orchestrion", taint: "on", group: "memory", suite: "overhead", builds: 3, count: 10, benchtime: "5x", cpu: 1, benchmark: "FullGC"}},
		{name: "memory group with taint off", arguments: []string{"-group=memory"}, want: options{tool: "orchestrion", taint: "off", group: "memory", suite: "overhead", builds: 3, count: 10, benchtime: "500ms", cpu: 1, benchmark: "^Benchmark(AllocationChurn|FullGC)$"}},
		{name: "burst group with taint off", arguments: []string{"-group=burst"}, wantError: "-group=burst needs -taint=on"},
		{name: "burst group with requests not sampled", arguments: []string{"-taint=sampled-out", "-group=burst"}, want: options{tool: "orchestrion", taint: "sampled-out", group: "burst", suite: "overhead", builds: 3, count: 10, benchtime: "500ms", cpu: 1, benchmark: "^Benchmark(HTTPRequestSources|HTTPRoundTrip|Health|RequestProcessing|TracedRequest)$"}},
		{name: "sampled out", arguments: []string{"-taint=sampled-out"}, want: options{tool: "orchestrion", taint: "sampled-out", group: "steady", suite: "overhead", builds: 3, count: 10, benchtime: "500ms", cpu: 1, benchmark: "^Benchmark(HTTPRequestSources|HTTPRoundTrip|Health|RequestProcessing|TracedRequest)$"}},
		{name: "invalid group", arguments: []string{"-group=all"}, wantError: `-group must be "steady", "memory" or "burst": "all"`},
		{name: "build suite", arguments: []string{"-suite=build", "-builds=1"}, want: options{tool: "orchestrion", taint: "off", group: "steady", suite: "build", builds: 1, count: 10, benchtime: "500ms", cpu: 1, benchmark: groups[groupSteady].benchmark}},
		{name: "invalid suite", arguments: []string{"-suite=link"}, wantError: `-suite must be "overhead" or "build": "link"`},
		{name: "zero builds", arguments: []string{"-builds=0"}, wantError: "-builds must be a single positive integer"},
		{name: "unknown flag", arguments: []string{"-unknown"}, wantError: "flag provided but not defined"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseFlags(test.arguments)
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("parseFlags() error = %v, want an error containing %q", err, test.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("parseFlags() = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestHelp(t *testing.T) {
	if _, err := parseFlags([]string{"-help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("parseFlags(-help) error = %v, want flag.ErrHelp", err)
	}
	var usage strings.Builder
	printUsage(&usage)
	if strings.Contains(usage.String(), "`") {
		t.Fatalf("usage contains a stray backtick:\n%s", usage.String())
	}
	for _, name := range []string{"-bench", "-benchtime", "-count", "-cpu", "-builds", "-group", "-outputdir", "-suite", "-taint", "-tool"} {
		if !strings.Contains(usage.String(), name) {
			t.Errorf("usage does not contain %q:\n%s", name, usage.String())
		}
	}
}

func TestOpenOutputRootUsesAbsolutePath(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "results")
	output, err := openOutputRoot(outputDir)
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(output.Name()) {
		t.Errorf("output root name = %q, want an absolute path", output.Name())
	}
	if err := output.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := output.Stat("."); err == nil {
		t.Fatal("closed output root remains usable")
	}
}

func TestInitializeArtifactsRejectsTraversal(t *testing.T) {
	output, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = output.Close() }()

	if err := initializeArtifacts(output, "valid.txt"); err != nil {
		t.Fatal(err)
	}
	if err := initializeArtifacts(output, "../escape.txt"); err == nil {
		t.Fatal("initializeArtifacts accepted a path outside the output root")
	}
}

func TestRetainTracerIntegration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orchestrion.tool.go")
	input := `package ddiast
import (
	_ "github.com/DataDog/orchestrion"
	_ "github.com/DataDog/dd-iast-go"
	_ "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	_ "github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)
`
	if err := os.WriteFile(path, []byte(input), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := retainTracerIntegration(path); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	output := string(contents)
	if strings.Contains(output, `"github.com/DataDog/dd-iast-go"`) ||
		strings.Contains(output, `"github.com/DataDog/dd-iast-go/`) {
		t.Fatalf("control integration file still imports dd-iast-go:\n%s", output)
	}
	if !strings.Contains(output, "github.com/DataDog/dd-trace-go/v2/ddtrace/tracer") {
		t.Fatalf("control integration file removed the tracer:\n%s", output)
	}
	if !strings.Contains(output, "github.com/DataDog/dd-trace-go/contrib/net/http/v2") {
		t.Fatalf("control integration file removed net/http tracing:\n%s", output)
	}
}

// TestRetainTracerIntegrationOtelc checks the control variant of otelc: the
// real otelc tool file of this module loses its dd-iast-go import, and keeps
// the dd-trace-go rules.
func TestRetainTracerIntegrationOtelc(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("..", toolFiles[toolOtelc]))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), toolFiles[toolOtelc])
	if err := os.WriteFile(path, input, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := retainTracerIntegration(path); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	output := string(contents)
	if strings.Contains(output, `"github.com/DataDog/dd-iast-go"`) ||
		strings.Contains(output, `"github.com/DataDog/dd-iast-go/`) {
		t.Fatalf("control integration file still imports dd-iast-go:\n%s", output)
	}
	for _, kept := range []string{
		"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer",
		"github.com/DataDog/dd-trace-go/v2/instrumentation/appsec/dyngo",
	} {
		if !strings.Contains(output, kept) {
			t.Fatalf("control integration file removed %s:\n%s", kept, output)
		}
	}
}

func TestToolEnvironment(t *testing.T) {
	t.Setenv("OTELC_TEST_GOCACHE", "")
	if env, err := toolEnvironment(toolOrchestrion); err != nil || env != nil {
		t.Fatalf("toolEnvironment(orchestrion) = %v, %v; want nil, nil", env, err)
	}

	env, err := toolEnvironment(toolOtelc)
	if err != nil {
		t.Fatal(err)
	}
	if len(env) != 1 || !strings.HasPrefix(env[0], "GOCACHE=") || !strings.HasSuffix(env[0], "-otelc") {
		t.Fatalf("toolEnvironment(otelc) = %v, want one GOCACHE=<cache>-otelc", env)
	}

	t.Setenv("GOCACHE", "off")
	env, err = toolEnvironment(toolOtelc)
	if err != nil {
		t.Fatal(err)
	}
	if env[0] == "GOCACHE=off-otelc" {
		t.Fatalf("toolEnvironment(otelc) with GOCACHE=off = %v, want the default cache", env)
	}

	cache := filepath.Join(t.TempDir(), "cache")
	t.Setenv("OTELC_TEST_GOCACHE", cache)
	env, err = toolEnvironment(toolOtelc)
	if err != nil {
		t.Fatal(err)
	}
	if env[0] != "GOCACHE="+cache {
		t.Fatalf("toolEnvironment(otelc) = %v, want GOCACHE=%s", env, cache)
	}

	t.Setenv("OTELC_TEST_GOCACHE", "relative")
	if _, err := toolEnvironment(toolOtelc); err == nil {
		t.Fatal("toolEnvironment(otelc) accepted a relative cache path")
	}
}

func TestBuildEnvironment(t *testing.T) {
	got := buildEnvironment(toolOrchestrion, []string{"A=1"}, "/src")
	if want := []string{"GOFLAGS=", "A=1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("buildEnvironment(orchestrion) = %v, want %v", got, want)
	}
	got = buildEnvironment(toolOtelc, []string{"GOCACHE=/cache"}, "/src")
	if want := []string{"GOFLAGS=", "GOCACHE=/cache", "OTELC_WORK_DIR=/src"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("buildEnvironment(otelc) = %v, want %v", got, want)
	}
}

func TestVariantEnvironment(t *testing.T) {
	tests := []struct {
		taint string
		want  []string
	}{
		{taint: taintOff, want: []string{"DD_IAST_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100", "DD_IAST_DEDUPLICATION_ENABLED=false", "DD_IAST_TAINT_TRACKING_ENABLED=false"}},
		{taint: taintOn, want: []string{"DD_IAST_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100", "DD_IAST_DEDUPLICATION_ENABLED=false", "DD_IAST_TAINT_TRACKING_ENABLED=true"}},
		{taint: taintSampledOut, want: []string{"DD_IAST_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=0", "DD_IAST_DEDUPLICATION_ENABLED=false", "DD_IAST_TAINT_TRACKING_ENABLED=true"}},
	}
	for _, test := range tests {
		for _, variant := range []string{variantControl, variantIAST} {
			t.Run(test.taint+"/"+variant, func(t *testing.T) {
				got := variantEnvironment(configuration{tool: toolOtelc, taint: test.taint}, variant)
				want := append(test.want[:len(test.want):len(test.want)],
					"DD_IAST_BENCH_TOOL=otelc", "DD_IAST_BENCH_EXPECT="+variant, "DD_IAST_BENCH_TAINT="+test.taint)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("variantEnvironment() = %v, want %v", got, want)
				}
			})
		}
	}
	// A process gets the environment of the runner, and then the settings of the mode. The settings must
	// win over a switch that the runner inherits: the last value of a variable is the one that a process
	// reads.
	t.Setenv("DD_IAST_TAINT_TRACKING_ENABLED", "true")
	for mode, want := range map[string]string{taintOff: "false", taintOn: "true", taintSampledOut: "true"} {
		environment := append(os.Environ(), variantEnvironment(configuration{tool: toolOrchestrion, taint: mode}, variantIAST)...)
		got := ""
		for _, variable := range environment {
			if value, found := strings.CutPrefix(variable, "DD_IAST_TAINT_TRACKING_ENABLED="); found {
				got = value
			}
		}
		if got != want {
			t.Errorf("mode %q with an inherited switch: DD_IAST_TAINT_TRACKING_ENABLED=%q, want %q", mode, got, want)
		}
	}
}

// TestGroupsHaveEachWorkload reads the benchmark functions of the module: each
// one must be in exactly 1 group, or a run in mode "on" does not measure it.
func TestGroupsHaveEachWorkload(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "overhead_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	for _, match := range regexp.MustCompile(`(?m)^func Benchmark(\w+)\(`).FindAllSubmatch(source, -1) {
		declared = append(declared, string(match[1]))
	}
	grouped := slices.Concat(steadyWorkloads, memoryWorkloads, burstWorkloads)
	slices.Sort(declared)
	slices.Sort(grouped)
	if !slices.Equal(declared, grouped) {
		t.Fatalf("workloads of the groups = %v, benchmark functions = %v", grouped, declared)
	}
	for _, workload := range requestWorkloads {
		if !slices.Contains(steadyWorkloads, workload) {
			t.Errorf("request workload %s is not in the steady group", workload)
		}
	}
}

func TestBuildMeasure(t *testing.T) {
	// The kernel gives the peak memory in kilobytes on linux, and in bytes on darwin.
	if got := peakRSSBytes(2048, "linux"); got != 2048<<10 {
		t.Errorf("peak memory on linux = %d bytes, want %d", got, 2048<<10)
	}
	if got := peakRSSBytes(2048, "darwin"); got != 2048 {
		t.Errorf("peak memory on darwin = %d bytes, want 2048", got)
	}
	measure := buildMeasure{wall: 3 * time.Second, cpu: 5 * time.Second, peakRSS: 1 << 30, binaryBytes: 42}
	const want = "BenchmarkBuild 1 3000000000 ns/op 5000000000 cpu-ns/op 1073741824 peak-rss-bytes 42 binary-bytes\n"
	if got := measure.line(); got != want {
		t.Errorf("line() = %q, want %q", got, want)
	}
}

func TestFieldValue(t *testing.T) {
	const cpuinfo = "processor\t: 0\nmodel name\t: Example CPU @ 2.50GHz\nmodel name\t: Other\n"
	if got := fieldValue(cpuinfo, "model name", ":"); got != "Example CPU @ 2.50GHz" {
		t.Errorf("CPU model = %q", got)
	}
	const release = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"
	if got := fieldValue(release, "PRETTY_NAME", "="); got != "Ubuntu 24.04.1 LTS" {
		t.Errorf("OS version = %q", got)
	}
	if got := fieldValue(release, "VERSION", "="); got != unknownHost {
		t.Errorf("missing field = %q, want %q", got, unknownHost)
	}
}

func TestCheckOtelcMatched(t *testing.T) {
	const (
		tracer = `{"module_path": "github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"}`
		iast   = `{"module_path": "github.com/DataDog/dd-iast-go/internal/build"}`
		other  = `{"module_path": "crypto/md5"}`
	)
	tests := []struct {
		name      string
		report    string
		iast      bool
		wantError string
	}{
		{name: "control", report: "[" + tracer + "," + other + "]"},
		{name: "IAST", report: "[" + tracer + "," + iast + "," + other + "]", iast: true},
		{name: "control with dd-iast-go", report: "[" + tracer + "," + iast + "]", wantError: "applied the rules of github.com/DataDog/dd-iast-go to the control variant"},
		{name: "IAST without dd-iast-go", report: "[" + tracer + "," + other + "]", iast: true, wantError: "did not apply the rules of github.com/DataDog/dd-iast-go"},
		{name: "no tracer", report: "[" + iast + "]", iast: true, wantError: "did not apply the rules of github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"},
		{name: "nothing matched", report: "null", wantError: "did not apply the rules of github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"},
		{name: "invalid", report: "{", wantError: "parse otelc build report"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := checkOtelcMatched([]byte(test.report), test.iast)
			if test.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("checkOtelcMatched() error = %v, want an error containing %q", err, test.wantError)
			}
		})
	}
}

func TestBenchmarkNames(t *testing.T) {
	results := fstest.MapFS{
		"results.txt": {Data: []byte("goos: linux\nBenchmarkHealth-4  100  10 ns/op\nBenchmarkHash-4  100  20 ns/op\nBenchmarkHealth-4  100  11 ns/op\nPASS\n")},
	}
	names, err := benchmarkNames(results, "results.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"BenchmarkHash-4", "BenchmarkHealth-4", "BenchmarkHealth-4"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("benchmarkNames() = %v, want %v", names, want)
	}
}

func TestCompareResultSets(t *testing.T) {
	tests := []struct {
		name      string
		control   string
		iast      string
		wantError string
	}{
		{name: "matching", control: "BenchmarkHealth-1 1 10 ns/op\n", iast: "BenchmarkHealth-1 1 12 ns/op\n"},
		{name: "mismatched", control: "BenchmarkHealth-1 1 10 ns/op\n", iast: "BenchmarkHash-1 1 12 ns/op\n", wantError: "result sets differ"},
		{name: "empty", control: "PASS\n", iast: "PASS\n", wantError: "matched no benchmarks"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			results := fstest.MapFS{
				"control.txt": {Data: []byte(test.control)},
				"iast.txt":    {Data: []byte(test.iast)},
			}
			err := compareResultSets(results, "control.txt", "iast.txt")
			if test.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("compareResultSets() error = %v, want an error containing %q", err, test.wantError)
			}
		})
	}
}
