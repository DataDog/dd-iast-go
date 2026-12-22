// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Command runner builds and compares the overhead benchmark variants.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	benchmarkPackage = "."

	controlResultsFile = "control.txt"
	iastResultsFile    = "iast.txt"
	comparisonFile     = "comparison.txt"
	metadataFile       = "metadata.txt"

	toolOrchestrion = "orchestrion"
	toolOtelc       = "otelc"

	taintOff        = "off"
	taintOn         = "on"
	taintSampledOut = "sampled-out"

	groupSteady = "steady"
	groupMemory = "memory"
	groupBurst  = "burst"

	suiteOverhead = "overhead"
	suiteBuild    = "build"

	variantControl = "control"
	variantIAST    = "iast"
)

// toolFiles are the files that select the integrations of each tool. The
// control variant removes the dd-iast-go imports from the file of its tool.
var toolFiles = map[string]string{
	toolOrchestrion: "orchestrion.tool.go",
	toolOtelc:       "otel.instrumentation.go",
}

type options struct {
	tool      string
	taint     string
	group     string
	suite     string
	builds    int
	outputDir string
	count     int
	benchtime string
	cpu       int
	benchmark string
}

type flagValues struct {
	tool      string
	taint     string
	group     string
	suite     string
	builds    string
	outputDir string
	count     string
	benchtime string
	cpu       string
	benchmark string
}

type configuration struct {
	tool       string
	taint      string
	group      string
	suite      string
	builds     int
	repository string
	module     string
	output     *os.Root
	count      int
	benchtime  string
	cpu        int
	benchmark  string
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(os.Stdout)
			return
		}
		fmt.Fprintln(os.Stderr, "overhead benchmark:", err)
		os.Exit(1)
	}
}

func run(arguments []string) (err error) {
	opts, err := parseFlags(arguments)
	if err != nil {
		return err
	}
	cfg, err := newConfiguration(opts)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, cfg.output.Close())
	}()
	artifacts := []string{controlResultsFile, iastResultsFile, comparisonFile, metadataFile}
	if cfg.suite == suiteBuild {
		artifacts = append(artifacts, plainResultsFile)
	}
	if err := initializeArtifacts(cfg.output, artifacts...); err != nil {
		return err
	}

	buildRoot, err := os.MkdirTemp("", "dd-iast-overhead-build-*")
	if err != nil {
		return fmt.Errorf("create build directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(buildRoot) }()

	controlSource := filepath.Join(buildRoot, "control-source")
	iastSource := filepath.Join(buildRoot, "iast-source")
	if err := copyModule(cfg.module, controlSource, cfg.output); err != nil {
		return fmt.Errorf("prepare control source: %w", err)
	}
	if err := copyModule(cfg.module, iastSource, cfg.output); err != nil {
		return fmt.Errorf("prepare IAST source: %w", err)
	}
	if err := retainTracerIntegration(filepath.Join(controlSource, toolFiles[cfg.tool])); err != nil {
		return err
	}
	for _, source := range []string{controlSource, iastSource} {
		replacement := "github.com/DataDog/dd-iast-go=" + cfg.repository
		if err := execute(source, nil, "go", "mod", "edit", "-replace="+replacement); err != nil {
			return fmt.Errorf("point benchmark module at current dd-iast-go source: %w", err)
		}
		if err := execute(source, nil, "go", "mod", "download"); err != nil {
			return fmt.Errorf("download benchmark dependencies: %w", err)
		}
	}

	controlBinary := filepath.Join(buildRoot, "control.test")
	iastBinary := filepath.Join(buildRoot, "iast.test")
	buildEnvironment, err := toolEnvironment(cfg.tool)
	if err != nil {
		return err
	}
	if cfg.suite == suiteBuild {
		return runBuildSuite(cfg, buildRoot, controlSource, iastSource, buildEnvironment)
	}
	if err := buildVariant(cfg.tool, buildEnvironment, "control", controlSource, controlBinary); err != nil {
		return err
	}
	if err := buildVariant(cfg.tool, buildEnvironment, "IAST", iastSource, iastBinary); err != nil {
		return err
	}
	if cfg.tool == toolOtelc {
		if err := checkOtelcBuild(controlSource, false); err != nil {
			return fmt.Errorf("check control variant: %w", err)
		}
		if err := checkOtelcBuild(iastSource, true); err != nil {
			return fmt.Errorf("check IAST variant: %w", err)
		}
	}

	fmt.Println("Validating benchmark variants...")
	if err := execute(controlSource, variantEnvironment(cfg, variantControl), controlBinary, "-test.run=^TestControlVariant$"); err != nil {
		return fmt.Errorf("validate control variant: %w", err)
	}
	if err := execute(iastSource, variantEnvironment(cfg, variantIAST), iastBinary, "-test.run=^(TestWovenVariant|TestTaintedWorkloads)$"); err != nil {
		return fmt.Errorf("validate IAST variant: %w", err)
	}

	if err := writeMetadata(cfg, metadataFile); err != nil {
		return err
	}

	for sample := 1; sample <= cfg.count; sample++ {
		fmt.Printf("Running sample %d/%d...\n", sample, cfg.count)
		variants := [][4]string{
			{controlSource, controlBinary, controlResultsFile, variantControl},
			{iastSource, iastBinary, iastResultsFile, variantIAST},
		}
		if sample%2 == 0 {
			variants[0], variants[1] = variants[1], variants[0]
		}
		for _, variant := range variants {
			if err := runSample(cfg, variant[0], variant[1], variant[2], variant[3]); err != nil {
				return err
			}
		}
	}

	if err := compareResultSets(cfg.output.FS(), controlResultsFile, iastResultsFile); err != nil {
		return err
	}
	if err := compare(cfg, comparisonFile, controlResultsFile, iastResultsFile); err != nil {
		return err
	}
	fmt.Println("Benchmark artifacts:", cfg.output.Name())
	return nil
}

func parseFlags(arguments []string) (options, error) {
	values := defaultFlagValues()
	flags := newFlagSet(&values)
	if err := flags.Parse(arguments); err != nil {
		return options{}, fmt.Errorf("%w (run with -help for usage)", err)
	}
	if flags.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}
	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })

	if _, ok := toolFiles[values.tool]; !ok {
		return options{}, fmt.Errorf("-tool must be %q or %q: %q", toolOrchestrion, toolOtelc, values.tool)
	}
	if _, ok := taintEnvironments[values.taint]; !ok {
		return options{}, fmt.Errorf("-taint must be %q, %q or %q: %q", taintOff, taintOn, taintSampledOut, values.taint)
	}
	if _, ok := groups[values.group]; !ok {
		return options{}, fmt.Errorf("-group must be %q, %q or %q: %q", groupSteady, groupMemory, groupBurst, values.group)
	}
	if values.suite != suiteOverhead && values.suite != suiteBuild {
		return options{}, fmt.Errorf("-suite must be %q or %q: %q", suiteOverhead, suiteBuild, values.suite)
	}
	builds, err := positiveInteger("-builds", values.builds)
	if err != nil {
		return options{}, err
	}
	selected, err := selectWorkloads(values.taint, values.group)
	if err != nil {
		return options{}, err
	}
	if !set["bench"] {
		values.benchmark = selected.benchmark
	}
	if !set["benchtime"] {
		values.benchtime = selected.benchtime
	}
	count, err := positiveInteger("-count", values.count)
	if err != nil {
		return options{}, err
	}
	cpu, err := positiveInteger("-cpu", values.cpu)
	if err != nil {
		return options{}, err
	}
	if values.benchmark == "" {
		return options{}, errors.New("-bench must not be empty")
	}
	for _, expression := range splitRegexp(values.benchmark) {
		if _, err := regexp.Compile(expression); err != nil {
			return options{}, fmt.Errorf("invalid -bench expression %q: %w", expression, err)
		}
	}
	if err := validateBenchtime(values.benchtime); err != nil {
		return options{}, err
	}

	return options{
		tool:      values.tool,
		taint:     values.taint,
		group:     values.group,
		suite:     values.suite,
		builds:    builds,
		outputDir: values.outputDir,
		count:     count,
		benchtime: values.benchtime,
		cpu:       cpu,
		benchmark: values.benchmark,
	}, nil
}

func defaultFlagValues() flagValues {
	return flagValues{
		tool:   toolOrchestrion,
		taint:  taintOff,
		group:  groupSteady,
		suite:  suiteOverhead,
		builds: "3",
		count:  "10",
		cpu:    "1",
	}
}

func newFlagSet(values *flagValues) *flag.FlagSet {
	flags := flag.NewFlagSet("runner", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&values.benchmark, "bench", values.benchmark, "run only benchmarks matching `regexp` (default: the workloads of the mode and the group)")
	flags.StringVar(&values.benchtime, "benchtime", values.benchtime, "run each benchmark for duration `d` or N iterations with Nx (default: 500ms, or the length of the group in mode on)")
	flags.StringVar(&values.count, "count", values.count, "run `n` independent process samples per variant")
	flags.StringVar(&values.cpu, "cpu", values.cpu, "use one positive GOMAXPROCS `value`")
	flags.StringVar(&values.builds, "builds", values.builds, "in the build suite, build each variant `n` times")
	flags.StringVar(&values.suite, "suite", values.suite, "measure the run-time overhead or the build with `suite` (overhead or build)")
	flags.StringVar(&values.group, "group", values.group, "in the modes off and on, run the workloads of `group` (steady, memory, or burst in mode on)")
	flags.StringVar(&values.taint, "taint", values.taint, "run the variants with taint tracking in `mode` (off, on or sampled-out)")
	flags.StringVar(&values.tool, "tool", values.tool, "build the variants with `tool` (orchestrion or otelc)")
	flags.StringVar(&values.outputDir, "outputdir", values.outputDir, "write artifacts to `directory` (default: temporary directory)")
	return flags
}

func printUsage(output io.Writer) {
	values := defaultFlagValues()
	flags := newFlagSet(&values)
	flags.SetOutput(output)
	_, _ = fmt.Fprintln(output, "Usage: runner [flags]")
	flags.PrintDefaults()
}

func positiveInteger(name, value string) (int, error) {
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return 0, fmt.Errorf("%s must be a single positive integer: %q", name, value)
	}
	return parsed, nil
}

// splitRegexp separates the slash-delimited expressions and top-level
// alternatives interpreted independently by go test. Delimiters in character
// classes and parentheses do not separate benchmark name components.
func splitRegexp(expression string) []string {
	var parts []string
	start := 0
	characterClassDepth := 0
	parenthesisDepth := 0
	for i := 0; i < len(expression); i++ {
		switch expression[i] {
		case '[':
			characterClassDepth++
		case ']':
			if characterClassDepth > 0 {
				characterClassDepth--
			}
		case '(':
			if characterClassDepth == 0 {
				parenthesisDepth++
			}
		case ')':
			if characterClassDepth == 0 {
				parenthesisDepth--
			}
		case '\\':
			i++
		case '/', '|':
			if characterClassDepth == 0 && parenthesisDepth == 0 {
				parts = append(parts, expression[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, expression[start:])
}

func validateBenchtime(value string) error {
	if strings.HasSuffix(value, "x") {
		iterations, err := strconv.ParseInt(strings.TrimSuffix(value, "x"), 10, 0)
		if err == nil && iterations > 0 {
			return nil
		}
	} else if duration, err := time.ParseDuration(value); err == nil && duration > 0 {
		return nil
	}
	return fmt.Errorf("-benchtime must be a positive duration or iteration count such as 100x: %q", value)
}

func newConfiguration(opts options) (configuration, error) {
	module, err := findModule()
	if err != nil {
		return configuration{}, err
	}
	repository := filepath.Clean(filepath.Join(module, "..", ".."))
	if _, err := os.Stat(filepath.Join(repository, "go.mod")); err != nil {
		return configuration{}, fmt.Errorf("find dd-iast-go source tree: %w", err)
	}

	output, err := openOutputRoot(opts.outputDir)
	if err != nil {
		return configuration{}, err
	}
	moduleInfo, err := os.Stat(module)
	if err != nil {
		_ = output.Close()
		return configuration{}, fmt.Errorf("inspect benchmark module: %w", err)
	}
	outputInfo, err := output.Stat(".")
	if err != nil {
		_ = output.Close()
		return configuration{}, fmt.Errorf("inspect output directory: %w", err)
	}
	if os.SameFile(moduleInfo, outputInfo) {
		_ = output.Close()
		return configuration{}, errors.New("-outputdir must not be the benchmark module directory")
	}

	return configuration{
		tool:       opts.tool,
		taint:      opts.taint,
		group:      opts.group,
		suite:      opts.suite,
		builds:     opts.builds,
		repository: repository,
		module:     module,
		output:     output,
		count:      opts.count,
		benchtime:  opts.benchtime,
		cpu:        opts.cpu,
		benchmark:  opts.benchmark,
	}, nil
}

func openOutputRoot(directory string) (*os.Root, error) {
	var err error
	if directory == "" {
		directory, err = os.MkdirTemp("", "dd-iast-overhead-results-*")
		if err != nil {
			return nil, fmt.Errorf("create results directory: %w", err)
		}
	} else if err := os.MkdirAll(directory, 0o755); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}
	directory, err = filepath.Abs(directory)
	if err != nil {
		return nil, fmt.Errorf("resolve output directory: %w", err)
	}
	output, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fmt.Errorf("open output directory: %w", err)
	}
	return output, nil
}

func findModule() (string, error) {
	directory, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(directory, "go.mod")); err == nil {
			return directory, nil
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return "", errors.New("could not find repository root")
		}
		directory = parent
	}
}

func initializeArtifacts(output *os.Root, names ...string) error {
	for _, name := range names {
		if err := output.WriteFile(name, nil, 0o644); err != nil {
			return fmt.Errorf("initialize %s: %w", name, err)
		}
	}
	return nil
}

func copyModule(source, destination string, output *os.Root) error {
	outputInfo, err := output.Stat(".")
	if err != nil {
		return fmt.Errorf("inspect output directory: %w", err)
	}
	return filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if os.SameFile(info, outputInfo) || entry.Name() == ".git" {
				return filepath.SkipDir
			}
		}
		if path == source {
			return os.MkdirAll(destination, 0o755)
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		input, err := os.Open(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			_ = input.Close()
			return err
		}
		outputFile, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			_ = input.Close()
			return err
		}
		_, copyErr := io.Copy(outputFile, input)
		inputCloseErr := input.Close()
		closeErr := outputFile.Close()
		return errors.Join(copyErr, inputCloseErr, closeErr)
	})
}

func retainTracerIntegration(path string) error {
	contents, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read control integrations: %w", err)
	}
	lines := strings.Split(string(contents), "\n")
	removed := 0
	kept := lines[:0]
	for _, line := range lines {
		if strings.Contains(line, `"github.com/DataDog/dd-iast-go"`) ||
			strings.Contains(line, `"github.com/DataDog/dd-iast-go/`) {
			removed++
			continue
		}
		kept = append(kept, line)
	}
	if removed == 0 {
		return errors.New("control build did not remove any dd-iast-go integrations")
	}
	if err := os.WriteFile(path, []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		return fmt.Errorf("write control integrations: %w", err)
	}
	return nil
}

func buildVariant(tool string, environment []string, name, source, binary string) error {
	fmt.Printf("Building %s benchmark binary with %s...\n", name, tool)
	if err := execute(source, buildEnvironment(tool, environment, source), "go", "tool", tool, "go", "test", "-c", "-o", binary, benchmarkPackage); err != nil {
		return fmt.Errorf("build %s variant: %w", name, err)
	}
	return nil
}

// buildEnvironment returns the extra environment of the build of the variant
// in source. execute adds it after the inherited environment, so it has
// priority.
func buildEnvironment(tool string, environment []string, source string) []string {
	result := append([]string{"GOFLAGS="}, environment...)
	if tool == toolOtelc {
		// otelc writes its build report in $OTELC_WORK_DIR/.otelc-build, and
		// checkOtelcBuild reads it from the source tree. Do not use an inherited
		// OTELC_WORK_DIR: the two variants must not share a work directory.
		result = append(result, "OTELC_WORK_DIR="+source)
	}
	return result
}

// toolEnvironment returns the extra environment to build with tool. otelc and
// Orchestrion must not share a build cache: when they do, a later Orchestrion
// build can fail at link time ("fingerprint mismatch"). otelc uses the
// directory in OTELC_TEST_GOCACHE (an absolute path) or, by default, the Go
// build cache directory with a "-otelc" suffix (the same rule as
// scripts/otelc-test.sh).
func toolEnvironment(tool string) ([]string, error) {
	if tool != toolOtelc {
		return nil, nil
	}
	cache := os.Getenv("OTELC_TEST_GOCACHE")
	if cache == "" {
		base, err := goCache()
		if err != nil {
			return nil, err
		}
		cache = base + "-otelc"
	}
	if !filepath.IsAbs(cache) {
		return nil, fmt.Errorf("otelc build cache must be an absolute path: %q", cache)
	}
	return []string{"GOCACHE=" + cache}, nil
}

// goCache returns the Go build cache directory. When GOCACHE is "off", it
// returns the default directory: otelc needs a build cache.
func goCache() (string, error) {
	cmd := exec.Command("go", "env", "GOCACHE")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("run go env GOCACHE: %w", err)
	}
	cache := strings.TrimSpace(string(output))
	if cache != "off" {
		return cache, nil
	}
	cmd = exec.Command("go", "env", "GOCACHE")
	cmd.Env = append(os.Environ(), "GOCACHE=")
	if output, err = cmd.Output(); err != nil {
		return "", fmt.Errorf("run go env GOCACHE: %w", err)
	}
	return strings.TrimSpace(string(output)), nil
}

const (
	otelcMatchedFile = ".otelc-build/matched.json"
	ddIastModule     = "github.com/DataDog/dd-iast-go"
	tracerPackage    = "github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)

// checkOtelcBuild reads the list of packages that otelc changed in the build in
// source, and checks it. Both variants must have the dd-trace-go tracer rules:
// this proves that otelc built the control variant too (the validation tests
// cannot prove it, because the control variant has no dd-iast-go rules). Only
// the IAST variant can have dd-iast-go rules.
func checkOtelcBuild(source string, iast bool) error {
	contents, err := os.ReadFile(filepath.Join(source, otelcMatchedFile))
	if err != nil {
		return fmt.Errorf("read otelc build report: %w", err)
	}
	return checkOtelcMatched(contents, iast)
}

func checkOtelcMatched(contents []byte, iast bool) error {
	var matched []struct {
		ModulePath string `json:"module_path"`
	}
	if err := json.Unmarshal(contents, &matched); err != nil {
		return fmt.Errorf("parse otelc build report: %w", err)
	}
	tracer, ddIast := false, false
	for _, entry := range matched {
		switch {
		case entry.ModulePath == tracerPackage:
			tracer = true
		case entry.ModulePath == ddIastModule || strings.HasPrefix(entry.ModulePath, ddIastModule+"/"):
			ddIast = true
		}
	}
	if !tracer {
		return fmt.Errorf("otelc did not apply the rules of %s", tracerPackage)
	}
	if iast && !ddIast {
		return fmt.Errorf("otelc did not apply the rules of %s", ddIastModule)
	}
	if !iast && ddIast {
		return fmt.Errorf("otelc applied the rules of %s to the control variant", ddIastModule)
	}
	return nil
}

// taintEnvironments gives the IAST settings of each taint tracking mode. The
// library reads them one time at start-up, so one process measures one mode.
var taintEnvironments = map[string][]string{
	// The runner adds these settings after its own environment, so "off" must
	// set the switch: a switch that the runner inherits would turn taint
	// tracking on.
	taintOff:        {"DD_IAST_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100", "DD_IAST_DEDUPLICATION_ENABLED=false", "DD_IAST_TAINT_TRACKING_ENABLED=false"},
	taintOn:         {"DD_IAST_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100", "DD_IAST_DEDUPLICATION_ENABLED=false", "DD_IAST_TAINT_TRACKING_ENABLED=true"},
	taintSampledOut: {"DD_IAST_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=0", "DD_IAST_DEDUPLICATION_ENABLED=false", "DD_IAST_TAINT_TRACKING_ENABLED=true"},
}

// selection is the default workloads of a run, and the default length of one
// sample of each workload.
type selection struct {
	benchmark, benchtime string
}

// In mode "on", a workload that makes labels waits for the runtime between
// its batches of iterations, so the length of a sample is a number of
// iterations: a duration of timed work would give a run time that depends on
// the speed of the operation.
var (
	// memoryWorkloads make and free many labels in one iteration.
	memoryWorkloads = []string{"AllocationChurn", "FullGC"}
	// burstWorkloads use up the taint memory of their process.
	burstWorkloads = []string{"TaintBurst"}
	// steadyWorkloads are all the other workloads.
	steadyWorkloads = []string{
		"Fmt", "HTTPRequestSources", "HTTPRoundTrip", "Health", "ReadAll", "RequestProcessing",
		"RequestProcessingParallel", "RuntimeLowerings", "RuntimeLoweringsCounted", "SQLSink", "SmallStringBytes",
		"SnapshotCheck", "StringsAndBytes", "TracedRequest", "WeakCipherActiveSpan", "WeakCipherNoActiveSpan",
		"WeakHashActiveSpan", "WeakHashNoActiveSpan",
	}
	// requestWorkloads serve HTTP requests. In mode "sampled-out", no request
	// makes a label, so the other workloads measure nothing there.
	requestWorkloads = []string{"HTTPRequestSources", "HTTPRoundTrip", "Health", "RequestProcessing", "TracedRequest"}

	groups = map[string]selection{
		groupSteady: {benchmark: benchmarkExpression(steadyWorkloads), benchtime: "2000x"},
		groupMemory: {benchmark: benchmarkExpression(memoryWorkloads), benchtime: "50x"},
		groupBurst:  {benchmark: benchmarkExpression(burstWorkloads), benchtime: "10000x"},
	}
)

func benchmarkExpression(workloads []string) string {
	return "^Benchmark(" + strings.Join(workloads, "|") + ")$"
}

// selectWorkloads returns the defaults of -bench and -benchtime. Mode "off"
// has the groups "steady" and "memory", with samples of 500 ms: a workload
// that measures a garbage collection must not run after the other workloads,
// because the time of a collection follows the live heap that they leave.
// Mode "sampled-out" has no group.
func selectWorkloads(taint, group string) (selection, error) {
	switch taint {
	case taintOn:
		return groups[group], nil
	case taintSampledOut:
		return selection{benchmark: benchmarkExpression(requestWorkloads), benchtime: "500ms"}, nil
	default:
		if group == groupBurst {
			return selection{}, fmt.Errorf("-group=%s needs -taint=%s: the workload measures dropped labels", groupBurst, taintOn)
		}
		return selection{benchmark: groups[group].benchmark, benchtime: "500ms"}, nil
	}
}

// variantEnvironment returns the extra environment of each process of a
// variant ("control" or "iast"): the validation and the samples must run with
// the same settings. The DD_IAST_BENCH_* variables tell the benchmark module
// what the runner expects from the process.
func variantEnvironment(cfg configuration, variant string) []string {
	environment := append([]string(nil), taintEnvironments[cfg.taint]...)
	return append(environment,
		"DD_IAST_BENCH_TOOL="+cfg.tool,
		"DD_IAST_BENCH_EXPECT="+variant,
		"DD_IAST_BENCH_TAINT="+cfg.taint,
	)
}

func runSample(cfg configuration, directory, binary, destination, variant string) error {
	file, err := cfg.output.OpenFile(destination, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	environment := append(variantEnvironment(cfg, variant), "GOMAXPROCS="+strconv.Itoa(cfg.cpu))
	runErr := executeWithWriters(directory, environment, file, os.Stderr, binary,
		"-test.run=^$",
		"-test.bench="+cfg.benchmark,
		"-test.benchmem",
		"-test.benchtime="+cfg.benchtime,
		"-test.cpu="+strconv.Itoa(cfg.cpu),
	)
	return errors.Join(runErr, file.Close())
}

func writeMetadata(cfg configuration, name string) error {
	revision, err := commandOutput(cfg.repository, "git", "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	goVersion, err := commandOutput(cfg.repository, "go", "version")
	if err != nil {
		return err
	}
	metadata := fmt.Sprintf("tool=%s\ntaint=%s\ngroup=%s\nsuite=%s\nrevision=%s\ngo_version=%s\ngoos=%s\ngoarch=%s\ncpu_model=%s\nos_version=%s\ncpu_count=%d\n",
		cfg.tool, cfg.taint, metadataGroup(cfg), cfg.suite, revision, goVersion, runtime.GOOS, runtime.GOARCH, cpuModel(), osVersion(), runtime.NumCPU())
	if cfg.suite == suiteBuild {
		metadata += fmt.Sprintf("builds=%d\n", cfg.builds)
	} else {
		metadata += fmt.Sprintf("count=%d\nbenchtime=%s\ncpu=%d\nbench=%s\n", cfg.count, cfg.benchtime, cfg.cpu, cfg.benchmark)
	}
	if err := cfg.output.WriteFile(name, []byte(metadata), 0o644); err != nil {
		return fmt.Errorf("write metadata: %w", err)
	}
	return nil
}

// metadataGroup returns the group of the run, or "none" when the mode has no
// group.
func metadataGroup(cfg configuration) string {
	if cfg.taint == taintSampledOut || cfg.suite == suiteBuild {
		return "none"
	}
	return cfg.group
}

const unknownHost = "unknown"

// cpuModel returns the name of the processor, for the reader of a result.
func cpuModel() string {
	switch runtime.GOOS {
	case "linux":
		if contents, err := os.ReadFile("/proc/cpuinfo"); err == nil {
			return fieldValue(string(contents), "model name", ":")
		}
	case "darwin":
		if model, err := commandOutput("", "sysctl", "-n", "machdep.cpu.brand_string"); err == nil && model != "" {
			return model
		}
	}
	return unknownHost
}

// osVersion returns the name and the version of the operating system.
func osVersion() string {
	switch runtime.GOOS {
	case "linux":
		if contents, err := os.ReadFile("/etc/os-release"); err == nil {
			return fieldValue(string(contents), "PRETTY_NAME", "=")
		}
	case "darwin":
		if version, err := commandOutput("", "sw_vers", "-productVersion"); err == nil && version != "" {
			return "macOS " + version
		}
	}
	return unknownHost
}

// fieldValue returns the value of the first "key<separator>value" line of
// contents, without the spaces and the quotes around it.
func fieldValue(contents, key, separator string) string {
	for line := range strings.SplitSeq(contents, "\n") {
		name, value, found := strings.Cut(line, separator)
		if found && strings.TrimSpace(name) == key {
			if value = strings.Trim(strings.TrimSpace(value), `"`); value != "" {
				return value
			}
		}
	}
	return unknownHost
}

func commandOutput(directory, command string, arguments ...string) (string, error) {
	cmd := exec.Command(command, arguments...)
	cmd.Dir = directory
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("run %s: %w", command, err)
	}
	return strings.TrimSpace(string(output)), nil
}

func compareResultSets(fsys fs.FS, control, iast string) error {
	controlNames, err := benchmarkNames(fsys, control)
	if err != nil {
		return err
	}
	iastNames, err := benchmarkNames(fsys, iast)
	if err != nil {
		return err
	}
	if len(controlNames) == 0 {
		return errors.New("benchmark expression matched no benchmarks")
	}
	if strings.Join(controlNames, "\n") != strings.Join(iastNames, "\n") {
		return fmt.Errorf("control and IAST benchmark result sets differ:\ncontrol: %v\nIAST: %v", controlNames, iastNames)
	}
	return nil
}

// compare writes the benchstat comparison of the result files to the file
// name, and to the standard output. benchstat prints the paths of its inputs:
// it runs in the output directory with relative names, so that the comparison
// does not contain the path of the output directory.
func compare(cfg configuration, name string, results ...string) error {
	if err := execute(cfg.module, nil, "go", "mod", "download", "golang.org/x/perf"); err != nil {
		return fmt.Errorf("download benchstat: %w", err)
	}
	// "go tool" finds benchstat only from the module directory: build it there.
	benchstat, err := commandOutput(cfg.module, "go", "tool", "-n", "benchstat")
	if err != nil {
		return fmt.Errorf("build benchstat: %w", err)
	}
	comparison, err := cfg.output.OpenFile(name, os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("open comparison: %w", err)
	}
	comparisonErr := executeWithWriters(cfg.output.Name(), nil, io.MultiWriter(os.Stdout, comparison), os.Stderr, benchstat, results...)
	closeErr := comparison.Close()
	if err := errors.Join(comparisonErr, closeErr); err != nil {
		return fmt.Errorf("compare results: %w", err)
	}
	return nil
}

func benchmarkNames(fsys fs.FS, path string) ([]string, error) {
	file, err := fsys.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	var names []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) > 0 && strings.HasPrefix(fields[0], "Benchmark") {
			names = append(names, fields[0])
		}
	}
	sort.Strings(names)
	return names, scanner.Err()
}

func execute(directory string, environment []string, command string, arguments ...string) error {
	return executeWithWriters(directory, environment, os.Stdout, os.Stderr, command, arguments...)
}

func executeWithWriters(directory string, environment []string, stdout, stderr io.Writer, command string, arguments ...string) error {
	cmd := exec.Command(command, arguments...)
	cmd.Dir = directory
	cmd.Env = append(os.Environ(), environment...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}
