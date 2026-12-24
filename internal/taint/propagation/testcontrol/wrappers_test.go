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

// wrapperKnobs replaces the knobs of all the wrappers for 1 test. It returns the state of each wrapper, which
// the test can change, and the failure that each start check got.
func wrapperKnobs(t *testing.T) (on map[string]*bool, restarts map[string]string) {
	t.Helper()
	ready := []*func() bool{&knobs.FmtReady, &knobs.StringsReady, &knobs.BytesReady, &knobs.StrconvReady, &knobs.URLReady, &knobs.JSONReady}
	restart := []*func(string){&knobs.RestartFmt, &knobs.RestartStrings, &knobs.RestartBytes, &knobs.RestartStrconv, &knobs.RestartURL, &knobs.RestartJSON, &knobs.RestartReaders}
	names := []string{"fmt", "strings", "bytes", "strconv", "url", "json", "readers"}
	readers := knobs.ReadersReady
	savedReady, savedRestart := make([]func() bool, len(ready)), make([]func(string), len(restart))
	for i, knob := range ready {
		savedReady[i] = *knob
	}
	for i, knob := range restart {
		savedRestart[i] = *knob
	}
	t.Cleanup(func() {
		for i, knob := range ready {
			*knob = savedReady[i]
		}
		for i, knob := range restart {
			*knob = savedRestart[i]
		}
		knobs.ReadersReady = readers
	})

	on, restarts = map[string]*bool{}, map[string]string{}
	for _, name := range names {
		state := true
		on[name] = &state
	}
	for i, knob := range ready {
		state := on[names[i]]
		*knob = func() bool { return *state }
	}
	for i, knob := range restart {
		name := names[i]
		*knob = func(failure string) { restarts[name] = failure }
	}
	knobs.ReadersReady = func() (bool, bool, bool) { return *on["readers"], true, true }
	return on, restarts
}

func TestRestartWrappers(t *testing.T) {
	on, restarts := wrapperKnobs(t)
	if !testcontrol.RestartWrappers("") {
		t.Error("all the wrappers are on, and the restart reports that they are not")
	}
	for name, failure := range restarts {
		if failure != "" {
			t.Errorf("a restart with no failure gave %q to the start check of %s", failure, name)
		}
	}
	if len(restarts) != 7 {
		t.Errorf("the restart ran %d start checks: %v", len(restarts), restarts)
	}

	*on["bytes"] = false
	if testcontrol.RestartWrappers("layout") {
		t.Error("the bytes wrappers are off, and the restart reports that all the wrappers are on")
	}
	// The wrappers of strconv and of net/url have no layout check.
	if restarts["fmt"] != "layout" || restarts["strings"] != "layout" || restarts["bytes"] != "layout" || restarts["readers"] != "layout" || restarts["json"] != "layout" ||
		restarts["strconv"] != "minor" || restarts["url"] != "minor" {
		t.Errorf("failures of the start checks: %v", restarts)
	}

	knobs.RestartFmt = nil
	if testcontrol.RestartWrappers("") {
		t.Error("a program with no wrappers reports that all the wrappers are on")
	}
}

func TestWrappersReady(t *testing.T) {
	on, _ := wrapperKnobs(t)
	if !testcontrol.WrappersReady() {
		t.Fatal("all the wrappers are on, and the control reports that they are not")
	}
	for _, name := range []string{"fmt", "strings", "bytes", "strconv", "url", "readers", "json"} {
		*on[name] = false
		if testcontrol.WrappersReady() {
			t.Errorf("the %s wrappers are off, and the control reports that all the wrappers are on", name)
		}
		*on[name] = true
	}
	knobs.FmtReady = nil
	if testcontrol.WrappersReady() {
		t.Error("a program with no wrappers reports that all the wrappers are on")
	}
}

func TestStopReadAll(t *testing.T) {
	ready, fail := knobs.Ready, knobs.FailSelfTest
	t.Cleanup(func() { knobs.Ready, knobs.FailSelfTest = ready, fail })

	knobs.Ready = nil
	if testcontrol.StopReadAll() {
		t.Error("a program with no io.ReadAll wrapper reports that the wrapper was on")
	}
	on, failed := false, 0
	knobs.Ready = func() bool { return on }
	knobs.FailSelfTest = func() { failed++; on = false }
	if testcontrol.StopReadAll() || failed != 0 {
		t.Errorf("the wrapper was off: %d self-test failures", failed)
	}
	on = true
	if !testcontrol.StopReadAll() || failed != 1 || on {
		t.Errorf("the wrapper was on: %d self-test failures, on %t", failed, on)
	}
}
