// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/_integration/otelc/internal/requeststate"
	"github.com/DataDog/dd-iast-go/internal/config"
)

// plainRequestState is the request state program, built one time with no instrumentation tool.
var plainRequestState struct {
	once      sync.Once
	dir, path string
	failure   string
}

func TestMain(m *testing.M) {
	code := m.Run()
	if plainRequestState.dir != "" {
		_ = os.RemoveAll(plainRequestState.dir)
	}
	os.Exit(code)
}

// plainTranscript runs the scenario in the program that has no instrumentation, with taint tracking requested.
func plainTranscript(t *testing.T, scenario string) []byte {
	t.Helper()
	plainRequestState.once.Do(func() {
		dir, err := os.MkdirTemp("", "requeststate")
		if err != nil {
			plainRequestState.failure = err.Error()
			return
		}
		plainRequestState.dir, plainRequestState.path = dir, filepath.Join(dir, "requeststate")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", "build", "-o", plainRequestState.path, "./cmd/requeststate") //nolint:gosec // The test runs the Go tool on its own program.
		cmd.Env = append(os.Environ(), "GOCACHE="+filepath.Join(dir, "cache"))
		if output, err := cmd.CombinedOutput(); err != nil {
			plainRequestState.failure = err.Error() + ": " + string(output)
		}
	})
	if plainRequestState.failure != "" {
		t.Fatalf("build with no instrumentation: %s", plainRequestState.failure)
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultChildDeadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, plainRequestState.path, scenario) //nolint:gosec // The test runs the program that it built.
	cmd.Env = append(os.Environ(), "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100",
		"DD_TRACE_STARTUP_LOGS=false", "DD_INSTRUMENTATION_TELEMETRY_ENABLED=false", "DD_REMOTE_CONFIGURATION_ENABLED=false")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("program with no instrumentation, scenario %s: %v: %s", scenario, err, stderr.String())
	}
	if strings.Contains(stderr.String(), requeststate.TaintedDiagnostic) {
		t.Fatalf("the program with no instrumentation has taint: it is not a control")
	}
	return output
}

const transcriptEnv = "IAST_REQUEST_STATE_TRANSCRIPT"

// wovenModes are the runs of the test binary: taint tracking on, off, and on with no analyzed request.
var wovenModes = []string{"on", "off", "sampled-out"}

// wovenTranscript runs the scenario in a child process of the test binary, and returns its transcript and its
// other output.
func wovenTranscript(t *testing.T, scenario, mode string) ([]byte, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), scenario+"-"+mode+".txt")
	env := []string{transcriptEnv + "=" + path}
	if mode == "off" {
		env = append(env, "DD_IAST_TAINT_TRACKING_ENABLED=false")
	}
	output := runChild(t, scenario+"/"+mode, env...)
	transcript, err := os.ReadFile(path) //nolint:gosec // The test made this path.
	if err != nil {
		t.Fatal(err)
	}
	return transcript, output
}

// requestStateChild runs in the child process: it writes the transcript of the scenario to the file that the
// parent gave.
func requestStateChild(t *testing.T, childMode string) {
	t.Helper()
	scenario, mode, _ := strings.Cut(childMode, "/")
	if mode == "sampled-out" {
		// The package of the common checks, which this test binary links, sets the sampling to 100 when it starts.
		config.RequestSamplingPct = 0
	}
	file, err := os.Create(os.Getenv(transcriptEnv)) //nolint:gosec // The parent process of the test gave this path.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if err := requeststate.Run(scenario, file, os.Stderr); err != nil {
		t.Fatal(err)
	}
}

// checkSameAsPlain checks that each woven run of the scenario gives the transcript of the program with no
// instrumentation, and that request data has taint only in the run with taint tracking on.
func checkSameAsPlain(t *testing.T, scenario string) {
	t.Helper()
	want := plainTranscript(t, scenario)
	if len(bytes.TrimSpace(want)) == 0 {
		t.Fatalf("%s: the program with no instrumentation wrote no transcript", scenario)
	}
	for _, mode := range wovenModes {
		got, output := wovenTranscript(t, scenario, mode)
		if !bytes.Equal(got, want) {
			t.Errorf("%s, taint tracking %s: the transcript differs from the build with no instrumentation:\n%s\nwant:\n%s", scenario, mode, got, want)
		}
		if tainted := strings.Contains(output, requeststate.TaintedDiagnostic); tainted != (mode == "on") {
			t.Errorf("%s, taint tracking %s: request data with taint: %t", scenario, mode, tainted)
		}
	}
}

func TestHeaderSourceKeepsRequestHeaderMap(t *testing.T) {
	if mode := childMode(t); mode != "" {
		requestStateChild(t, mode)
		return
	}
	checkSameAsPlain(t, "state")
}

func TestParseFormSourceHasNoDataRace(t *testing.T) {
	if mode := childMode(t); mode != "" {
		requestStateChild(t, mode)
		return
	}
	// A child process with a data race fails, so the runs below also prove that the form sources add no race.
	checkSameAsPlain(t, "reparse")
	if !raceDetector() {
		t.Log("the test binary has no race detector: the check for data races did not run")
		return
	}
	// The control has a data race with no instrumentation too: the race detector must report it.
	output, err := startChild(t, "race-control/on", transcriptEnv+"="+filepath.Join(t.TempDir(), "race-control.txt"))
	if err == nil || !strings.Contains(output, "WARNING: DATA RACE") {
		t.Fatalf("the race detector did not report the control: %v\n%s", err, output)
	}
}

func TestWrappersMatchUnwovenBehavior(t *testing.T) {
	if mode := childMode(t); mode != "" {
		requestStateChild(t, mode)
		return
	}
	checkSameAsPlain(t, "wrappers")
}
