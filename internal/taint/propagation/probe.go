// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"io"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// probeFailure forces a self-test failure, for tests.
var probeFailure string

// probeReader gives a labelled value in reads of at most 512 bytes, so that the result has several chunks.
type probeReader struct {
	value []byte
	off   int
}

func (r *probeReader) Read(p []byte) (int, error) {
	if r.off == len(r.value) {
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), 512)], r.value[r.off:])
	heapranges.Copy(unsafe.Pointer(unsafe.SliceData(p)), unsafe.Pointer(&r.value[r.off]), uintptr(n), heapranges.Exposed, heapranges.NoOwner) //nolint:gosec // Both slices stay live through the call.
	r.off += n
	return n, nil
}

// readAllHookPoints is the number of functions of io that the rules hook.
const readAllHookPoints = 1

func init() {
	if ioWoven {
		telemetry.InstrumentedPropagation.Add(readAllHookPoints)
	}
	startReadAll()
}

// startReadAll turns the io.ReadAll wrapper on when its self-test passes.
func startReadAll() {
	if !ioWoven || !heapranges.Enabled() {
		return
	}
	setReady(true)
	if reason := probeReadAll(); reason != "" {
		setReady(false)
		telemetry.HeapTaintProbeFailures.Add(1)
		instrumentation.Instance.Logger().Warn("io.ReadAll taint propagation disabled: %s", reason)
	}
}

// probeReadAll checks that the woven io.ReadAll keeps the ranges of every read in a result of several chunks.
func probeReadAll() (reason string) {
	defer func() {
		if recover() != nil {
			reason = "self-test: panic"
		}
	}()
	const size = 2048
	value := make([]byte, size)
	for i := range value {
		value[i] = byte(i)
	}
	if !heapranges.Set(unsafe.Pointer(&value[0]), size, 1, heapranges.Immutable) { //nolint:gosec // The value stays live through the call.
		return "self-test: label"
	}
	defer heapranges.Clear(unsafe.Pointer(&value[0]), size) //nolint:gosec // The value stays live through the call.
	heapranges.SetGoroutineToken(probeToken)
	result, err := io.ReadAll(&probeReader{value: value})
	// A hook that is not installed leaves the token: take it back.
	missing := heapranges.TakeGoroutineToken(probeToken)
	if err != nil || len(result) != size {
		return "self-test: read"
	}
	p := unsafe.Pointer(&result[0]) //nolint:gosec // The result stays live through the calls.
	defer heapranges.Clear(p, size)
	var storage [heapranges.MaxRanges]heapranges.Range
	covered := uint32(0)
	for _, r := range heapranges.Ranges(p, size, storage[:0]) {
		if r.Off != covered {
			break
		}
		covered += r.Len
	}
	if probeFailure == "readall" || missing || covered != size {
		return "self-test: a result of several chunks lost its ranges"
	}
	return ""
}
