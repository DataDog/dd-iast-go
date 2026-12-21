// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

const (
	plainResultsFile = "plain.txt"

	// minimumFreeBytes is the free disk space that one build needs: a cold Go
	// build cache of this module is 1 to 2 GB, and the build also writes its
	// work directory.
	minimumFreeBytes = 5 << 30
)

// buildVariantSpec is one way to build the benchmark binary.
type buildVariantSpec struct {
	name    string
	results string
	source  string
	// tool is empty for a build with no compile-time instrumentation tool.
	tool string
}

// buildMeasure is the cost of one build.
type buildMeasure struct {
	wall, cpu   time.Duration
	peakRSS     int64
	binaryBytes int64
}

// line returns the measure as one result line in the Go benchmark format, so
// that benchstat compares the variants.
func (m buildMeasure) line() string {
	return fmt.Sprintf("BenchmarkBuild 1 %d ns/op %d cpu-ns/op %d peak-rss-bytes %d binary-bytes\n",
		m.wall.Nanoseconds(), m.cpu.Nanoseconds(), m.peakRSS, m.binaryBytes)
}

// peakRSSBytes converts the ru_maxrss value of a process to bytes: the kernel
// gives it in kilobytes on linux, and in bytes on darwin.
func peakRSSBytes(maxRSS int64, goos string) int64 {
	if goos == "darwin" {
		return maxRSS
	}
	return maxRSS << 10
}

// runBuildSuite measures cfg.builds cold builds of each variant: with no
// tool, with the tool and no dd-iast-go (control), and with the tool and
// dd-iast-go (woven).
func runBuildSuite(cfg configuration, buildRoot, controlSource, iastSource string, toolEnv []string) error {
	variants := []buildVariantSpec{
		{name: "plain", results: plainResultsFile, source: iastSource},
		{name: "control", results: controlResultsFile, source: controlSource, tool: cfg.tool},
		{name: "IAST", results: iastResultsFile, source: iastSource, tool: cfg.tool},
	}
	header := fmt.Sprintf("goos: %s\ngoarch: %s\npkg: github.com/DataDog/dd-iast-go/benchmarks/overhead\n", runtime.GOOS, runtime.GOARCH)
	for _, variant := range variants {
		if err := cfg.output.WriteFile(variant.results, []byte(header), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", variant.results, err)
		}
	}
	if err := writeMetadata(cfg, metadataFile); err != nil {
		return err
	}
	for build := 1; build <= cfg.builds; build++ {
		for _, variant := range variants {
			fmt.Printf("Build %d/%d of the %s variant...\n", build, cfg.builds, variant.name)
			measure, err := measureBuild(cfg, variant, buildRoot, toolEnv)
			if err != nil {
				return fmt.Errorf("build %s variant: %w", variant.name, err)
			}
			file, err := cfg.output.OpenFile(variant.results, os.O_APPEND|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			_, writeErr := file.WriteString(measure.line())
			if err := errors.Join(writeErr, file.Close()); err != nil {
				return err
			}
		}
	}
	if err := compare(cfg, comparisonFile, plainResultsFile, controlResultsFile, iastResultsFile); err != nil {
		return err
	}
	fmt.Println("Benchmark artifacts:", cfg.output.Name())
	return nil
}

// measureBuild builds the benchmark binary of a variant one time, with a new
// empty Go build cache: a cold cache is the worst case, and the only state
// that is the same for each run. With a tool, the build of the tool itself is
// in the measure, as it is for the first build of a user.
func measureBuild(cfg configuration, variant buildVariantSpec, buildRoot string, toolEnv []string) (measure buildMeasure, err error) {
	free, known := freeDiskBytes(buildRoot)
	if known && free < minimumFreeBytes {
		return measure, fmt.Errorf("%d bytes of free disk space in %s: a build needs %d", free, buildRoot, int64(minimumFreeBytes))
	}
	cache, err := os.MkdirTemp(buildRoot, "gocache-*")
	if err != nil {
		return measure, err
	}
	defer func() {
		// The Go build cache has read-only directories.
		_ = filepath.WalkDir(cache, func(path string, entry os.DirEntry, _ error) error {
			if entry != nil && entry.IsDir() {
				_ = os.Chmod(path, 0o755)
			}
			return nil
		})
		err = errors.Join(err, os.RemoveAll(cache))
	}()
	binary := filepath.Join(buildRoot, "build-suite.test")
	_ = os.Remove(binary)
	// otelc keeps the result of its last build in the source tree.
	if err := os.RemoveAll(filepath.Join(variant.source, ".otelc-build")); err != nil {
		return measure, err
	}

	arguments := []string{"test", "-c", "-o", binary, benchmarkPackage}
	environment := []string{"GOFLAGS="}
	if variant.tool != "" {
		arguments = append([]string{"tool", variant.tool, "go"}, arguments...)
		environment = buildEnvironment(variant.tool, toolEnv, variant.source)
	}
	cmd := exec.Command("go", arguments...)
	cmd.Dir = variant.source
	// The cache of this build has priority over the cache of the tool.
	cmd.Env = append(append(os.Environ(), environment...), "GOCACHE="+cache)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	start := time.Now()
	if err := cmd.Run(); err != nil {
		return measure, err
	}
	measure.wall = time.Since(start)
	measure.cpu = cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime()
	measure.peakRSS = peakRSSBytes(maxRSS(cmd.ProcessState), runtime.GOOS)
	info, err := os.Stat(binary)
	if err != nil {
		return measure, err
	}
	measure.binaryBytes = info.Size()
	return measure, nil
}
