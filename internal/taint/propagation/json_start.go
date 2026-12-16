// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"encoding/json"
	"strings"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// jsonHooks names the hooks of the first implementation of encoding/json, in the order of the self-test.
var jsonHooks = [...]struct {
	hook uint32
	name string
}{
	{jsonHookRefill, "(*Decoder).refill"},
	{jsonHookUnmarshal, "(*decodeState).unmarshal"},
	{jsonHookLiteralStore, "(*decodeState).literalStore"},
	{jsonHookUnquoteBytes, "unquoteBytes"},
	{jsonHookValueQuoted, "(*decodeState).valueQuoted"},
}

// jsonHookPoints is the number of functions of the first implementation of encoding/json that the rules hook.
const jsonHookPoints = uint64(len(jsonHooks))

func init() {
	if jsonWoven {
		telemetry.InstrumentedPropagation.Add(jsonHookPoints)
	}
	if jsonVariant() == jsonVariantV1 {
		knobs.JSONHookPoints = jsonHookPoints
	}
	startJSON()
}

// startJSON turns the encoding/json wrappers on when the Go version is a supported one, the build has the
// implementation of encoding/json that the hooks are for, with the expected fields, and the self-test passes.
func startJSON() {
	setJSONReady(false)
	if !jsonWoven || !heapranges.Enabled() {
		return
	}
	reason := ""
	switch {
	case !supportedMinor():
		reason = "unsupported Go version " + goVersion()
	default:
		var ok bool
		if jsonFields, ok = probeJSONLayout(); !ok {
			reason = "the fields of json.Decoder changed"
			break
		}
		setJSONReady(true)
		if hook := probeJSON(); hook != "" {
			setJSONReady(false)
			reason = "self-test: the hook of " + hook + " does not work"
		}
	}
	if reason != "" {
		telemetry.HeapTaintProbeFailures.Add(1)
		instrumentation.Instance.Logger().Warn("encoding/json taint propagation disabled: %s", reason)
	}
}

const (
	// jsonProbePadding makes the document of the self-test larger than the first buffer of a decoder.
	jsonProbePadding = 600
	// The labelled bytes are inside the first string of the document.
	jsonProbeFirst, jsonProbeFirstEnd = 24, 40
)

type jsonProbeValue struct {
	Plain   string `json:"plain"`
	Escaped string `json:"escaped"`
	Quoted  string `json:"quoted,string"`
}

// probeJSON decodes a document that the reader gives with a labelled part, and checks that each hook ran. It
// returns the name of the first hook that does not work, or "" when all work. The label names no request, so
// the decoded value must have no range, and the bytes of the document must keep theirs.
func probeJSON() (hook string) {
	defer func() {
		if recover() != nil {
			hook = "encoding/json (panic)"
		}
	}()
	document := []byte(`{"plain":"` + strings.Repeat("a", jsonProbePadding) + `","escaped":"a\tb","quoted":"\"q\""}`)
	probeKept = append(probeKept[:0], document)
	defer func() {
		for _, memory := range probeKept {
			heapranges.Clear(bytesData(memory), uintptr(len(memory)))
		}
		probeKept = nil
	}()
	if !heapranges.Set(unsafe.Add(bytesData(document), jsonProbeFirst), jsonProbeFirstEnd-jsonProbeFirst, probeOrigin, heapranges.Immutable) {
		return "encoding/json (label)"
	}
	jsonProbeSeen.Store(0)
	jsonProbing.Store(true)
	decoder := json.NewDecoder(&probeReader{value: document})
	var value jsonProbeValue
	err := decoder.Decode(&value)
	jsonProbing.Store(false)
	seen := jsonProbeSeen.Load()
	if err != nil || len(value.Plain) != jsonProbePadding {
		return "encoding/json (decode)"
	}
	buffer := *(*[]byte)(unsafe.Add(unsafe.Pointer(decoder), jsonFields.buf))                                           //nolint:gosec // The layout check found the field.
	probeKept = append(probeKept, buffer[:cap(buffer)], unsafe.Slice(unsafe.StringData(value.Plain), len(value.Plain))) //nolint:gosec // The self-test only clears the ranges of this memory.
	for _, entry := range jsonHooks {
		failed := probeFailure == entry.name || seen&entry.hook == 0
		switch entry.hook {
		case jsonHookRefill:
			// The second read moved the labelled bytes to a larger array.
			failed = failed || len(buffer) != len(document) || !coveredBytes(buffer, jsonProbeFirst, jsonProbeFirstEnd)
		case jsonHookLiteralStore:
			failed = failed || heapranges.MayHaveTaint(stringData(value.Plain), uintptr(len(value.Plain)))
		}
		if failed {
			return entry.name
		}
	}
	return ""
}
