// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package testcontrol_test

import (
	"testing"

	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/testcontrol"
)

// keepFmtKnobs puts the knobs of the fmt wrappers back when the test ends.
func keepFmtKnobs(t *testing.T) {
	t.Helper()
	ready, scanned, fail, probe := knobs.FmtReady, knobs.ScannedBytes, knobs.FailFmtAnalysis, knobs.ProbeFmt
	t.Cleanup(func() {
		knobs.FmtReady, knobs.ScannedBytes, knobs.FailFmtAnalysis, knobs.ProbeFmt = ready, scanned, fail, probe
	})
}

// TestFmtControlsWithoutWrappers checks the controls in the state of a program that has no fmt wrappers.
func TestFmtControlsWithoutWrappers(t *testing.T) {
	keepFmtKnobs(t)
	knobs.FmtReady, knobs.ScannedBytes, knobs.FailFmtAnalysis, knobs.ProbeFmt = nil, nil, nil, nil

	testcontrol.FailFmtAnalysis(1)
	if testcontrol.FmtReady() || testcontrol.ScannedBytes() != 0 || testcontrol.ProbeFmt() != "" {
		t.Errorf("with no wrappers: ready %t, %d scanned bytes, probe %q", testcontrol.FmtReady(), testcontrol.ScannedBytes(), testcontrol.ProbeFmt())
	}
}

func TestFmtControlsUseTheWrappers(t *testing.T) {
	keepFmtKnobs(t)
	var failAt int64
	knobs.FmtReady = func() bool { return true }
	knobs.ScannedBytes = func() uint64 { return 7 }
	knobs.FailFmtAnalysis = func(n int64) { failAt = n }
	knobs.ProbeFmt = func() string { return "fmt.Sprintf" }

	testcontrol.FailFmtAnalysis(3)
	if !testcontrol.FmtReady() || testcontrol.ScannedBytes() != 7 || failAt != 3 || testcontrol.ProbeFmt() != "fmt.Sprintf" {
		t.Errorf("ready %t, %d scanned bytes, failure at call %d, probe %q", testcontrol.FmtReady(), testcontrol.ScannedBytes(), failAt, testcontrol.ProbeFmt())
	}
}
