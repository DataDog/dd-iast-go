// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// TestJSONSelfTestFindsAMissingHook checks that the self-test of the JSON wrappers names the hook that does
// not work, with 1 log line and 1 count, that the decoder then gives the same values with no range, and that
// the wrappers work again after a start with no failure.
func TestJSONSelfTestFindsAMissingHook(t *testing.T) {
	requireJSONBuild(t)
	hooks := jsonHookNames()
	if !runChild(t) {
		for _, hook := range hooks {
			if logged := jsonDisabled() + "self-test: the hook of " + hook + " does not work"; strings.Count(childOutput, logged) != 1 {
				t.Errorf("the child logged %q %d times:\n%s", logged, strings.Count(childOutput, logged), childOutput)
			}
		}
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer finish()
	if !knobs.JSONReady() || !jsonTainted(f) {
		t.Fatal("the JSON wrappers do not work before the checks")
	}
	for _, hook := range hooks {
		failures := telemetry.HeapTaintProbeFailures.Load()
		knobs.RestartJSON(hook)
		if knobs.JSONReady() || telemetry.HeapTaintProbeFailures.Load() != failures+1 {
			t.Errorf("a failed self-test of %s: wrappers on: %v, %d failures counted", hook, knobs.JSONReady(), telemetry.HeapTaintProbeFailures.Load()-failures)
		}
		if jsonTainted(f) {
			t.Errorf("a failed self-test of %s: the wrappers still give ranges", hook)
		}
		var value jsonDocument
		if err := json.Unmarshal([]byte(`{"name":"a\tb","count":"\"7\""}`), &value); err != nil || value.Name != "a\tb" || value.Count != "7" {
			t.Errorf("a failed self-test of %s: decoded %+v: %v", hook, value, err)
		}
	}
	if !restartJSON() || !jsonTainted(f) {
		t.Fatal("the JSON wrappers do not work after a start with no failure")
	}
}

// TestJSONTelemetry checks that the count of the executed propagations has 1 for each call of a hooked JSON
// function in a request that is analyzed, and 0 in other cases.
func TestJSONTelemetry(t *testing.T) {
	requireJSONBuild(t)
	count := func(call func()) uint64 {
		before := telemetry.ExecutedPropagation.Load()
		call()
		return telemetry.ExecutedPropagation.Load() - before
	}
	// The first implementation: Unmarshal calls unmarshal 1 time, then literalStore and unquoteBytes for the
	// string: bytes has no hook on this path. The second one: Unmarshal, makeString, and 2 calls of fetch, which
	// look for more input before and after the value.
	calls := uint64(3)
	if !firstJSON() {
		calls = 4
	}
	decode := func() {
		var value string
		if err := json.Unmarshal([]byte(`"text"`), &value); err != nil || value != "text" {
			t.Errorf("decoded %q: %v", value, err)
		}
	}
	if !runChild(t) {
		// Taint tracking is off in this process.
		if got := count(decode); got != 0 {
			t.Errorf("taint tracking off: %d calls counted", got)
		}
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	_, finish := newFixture(t)
	defer finish()
	if got := count(decode); got != calls {
		t.Errorf("in a request: %d calls counted, want %d", got, calls)
	}
	done := make(chan uint64)
	go func() { done <- count(decode) }()
	if got := <-done; got != 0 {
		t.Errorf("a goroutine with no request: %d calls counted", got)
	}
}
