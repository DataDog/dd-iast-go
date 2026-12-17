// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/_integration/otelc/internal/hookmanifest"
	"github.com/DataDog/dd-iast-go/_integration/otelc/internal/testdata/sentinel"
	"github.com/DataDog/dd-iast-go/internal/build"
)

// parityWitnesses are the hooks that the 2 tools install with different mechanisms, by the name of their
// witness in the sentinel. A build that passes with a tool is not a proof that the tool installed the hook:
// each witness uses its hook, and fails when the hook does not work. A change that adds such a hook adds its
// witness here.
var parityWitnesses = []struct{ what, hook string }{
	{"the allocator clears the ranges of a dead object before it gives its address again", "heap_sweep_reuse"},
	{"a copy of the runtime keeps the ranges", "heap_concat_copy"},
	{"io.ReadAll keeps the ranges of a result of several chunks", "io_readall_chunks"},
	{"the decoder of encoding/json keeps the ranges when it moves its buffer and when it grows it", "json_refill_ranges"},
}

// TestParityWitnesses runs each witness with the tool that built the test: CI runs the test with the 2 tools.
// Each witness must pass with taint tracking on, and must fail with taint tracking off: a witness that passes
// with no hook proves nothing.
func TestParityWitnesses(t *testing.T) {
	mode := childMode(t)
	if mode == "" {
		runChild(t, "on")
		runChild(t, "off", "DD_IAST_TAINT_TRACKING_ENABLED=false")
		return
	}
	if tool := build.Tool(); tool != build.ToolOrchestrion && tool != build.ToolOtelc {
		t.Fatalf("the build tool is %q", tool)
	}
	manifest, err := hookmanifest.Parse(strings.NewReader(sentinel.Manifest()))
	if err != nil {
		t.Fatal(err)
	}
	expected := manifest.Expected(hookmanifest.GoMinor(runtime.Version()), runtime.GOOS, runtime.GOARCH)
	for _, witness := range parityWitnesses {
		// The sentinel program checks the same hook in each job of CI.
		if !slices.Contains(expected, witness.hook) {
			t.Errorf("%s: the manifest of the sentinel has no hook %s for this Go version and this platform", witness.what, witness.hook)
		}
		err := sentinel.Witness(witness.hook)
		switch {
		case mode == "on" && err != nil:
			t.Errorf("%s: %v", witness.what, err)
		case mode == "off" && err == nil:
			t.Errorf("%s: the witness passes with taint tracking off", witness.what)
		}
	}
}
