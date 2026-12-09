// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Command probeprog reports the state of the io.ReadAll wrapper after the self-tests of a woven program.
package main

import (
	"encoding/json"
	"os"
	"strings"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// The globals keep the values on the heap: the heap range API hides its pointers from escape analysis.
var value, sink string

// The telemetry heartbeat of the tracer, which starts in main, resets the counter.
var failuresAtInit = telemetry.HeapTaintProbeFailures.Load()

func main() {
	value = strings.Clone("probeprog-labelled-value")
	labelled := heapranges.Set(unsafe.Pointer(unsafe.StringData(value)), uintptr(len(value)), 1, heapranges.Immutable) //nolint:gosec // The string stays live through the call.
	sink = "prefix-" + value
	result := struct {
		Enabled  bool   `json:"enabled"`
		Ready    bool   `json:"ready"`
		Failures uint64 `json:"failures"`
		Concat   bool   `json:"concat"`
	}{
		Enabled:  heapranges.Enabled(),
		Ready:    knobs.Ready(),
		Failures: failuresAtInit,
		Concat:   labelled && heapranges.Any(unsafe.Pointer(unsafe.StringData(sink)), uintptr(len(sink))), //nolint:gosec // The string stays live through the call.
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		os.Exit(1)
	}
}
