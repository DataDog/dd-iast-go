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

// jsonV2Hooks names the hooks of the second implementation of encoding/json, in the order of the self-test.
var jsonV2Hooks = [...]struct {
	hook uint32
	name string
}{
	{jsonV2HookDecode, "(*Decoder).Decode"},
	{jsonV2HookReadValue, "jsontext.(*Decoder).ReadValue"},
	{jsonV2HookFetch, "jsontext.(*decoderState).fetch"},
	{jsonV2HookUnmarshal, "v2.Unmarshal"},
	{jsonV2HookMakeString, "v2.makeString"},
	{jsonV2HookObjectAny, "v2.unmarshalObjectAny"},
	{jsonV2HookAppendUnquote, "jsonwire.AppendUnquote"},
	{jsonV2HookUnreadBuffer, "jsontext.(*Decoder).UnreadBuffer"},
}

// jsonV2HookPoints is the number of functions of the second implementation of encoding/json that the rules hook.
const jsonV2HookPoints = uint64(len(jsonV2Hooks))

func init() {
	if jsonV2Woven {
		telemetry.InstrumentedPropagation.Add(jsonV2HookPoints)
	}
	if jsonVariant() == jsonVariantV2 {
		knobs.JSONHookPoints = jsonV2HookPoints
	}
	startJSONV2()
}

// startJSONV2 turns the wrappers of the second implementation of encoding/json on when the Go version is one
// that has drift goldens for it, the build has that implementation, with the expected fields, and the
// self-test passes.
func startJSONV2() {
	setJSONV2Ready(false)
	jsonV2Off.Store(0)
	if !jsonV2Woven || !heapranges.Enabled() {
		return
	}
	reason := ""
	switch {
	case !minorIn(jsonV2Minors[:]):
		reason = "unsupported Go version " + goVersion()
	default:
		var ok bool
		if jsonV2Fields, ok = probeJSONV2Layout(); !ok {
			reason = "the fields of json.Decoder or of jsontext.Decoder changed"
			break
		}
		setJSONV2Ready(true)
		if hook := probeJSONV2(); hook != "" {
			setJSONV2Ready(false)
			reason = "self-test: the hook of " + hook + " does not work"
		}
	}
	if reason != "" {
		telemetry.HeapTaintProbeFailures.Add(1)
		instrumentation.Instance.Logger().Warn("encoding/json/v2 taint propagation disabled: %s", reason)
	}
}

// probeJSONV2 decodes a document that the reader gives with a labelled part, and checks that each hook ran. It
// returns the name of the first hook that does not work, or "" when all work. The label names no request, so
// the decoded value must have no range, and the bytes of the document must keep theirs.
func probeJSONV2() (hook string) {
	defer func() {
		if recover() != nil {
			hook = "encoding/json/v2 (panic)"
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
		return "encoding/json/v2 (label)"
	}
	jsonProbeSeen.Store(0)
	jsonProbing.Store(true)
	decoder := json.NewDecoder(&probeReader{value: document})
	var value jsonProbeValue
	err := decoder.Decode(&value)
	inner := *(*unsafe.Pointer)(unsafe.Add(unsafe.Pointer(decoder), jsonV2Fields.dec)) //nolint:gosec // The layout check found the field.
	var buffer []byte
	if inner != nil {
		buffer = *(*[]byte)(unsafe.Add(inner, jsonV2Fields.buf))
	}
	// The reads moved the labelled bytes to larger arrays.
	moved := len(buffer) == len(document) && coveredBytes(buffer, jsonProbeFirst, jsonProbeFirstEnd)
	_ = decoder.Buffered()
	objectErr := probeJSONV2Object()
	jsonProbing.Store(false)
	seen := jsonProbeSeen.Load()
	if err != nil || objectErr != nil || len(value.Plain) != jsonProbePadding || value.Escaped != "a\tb" {
		return "encoding/json/v2 (decode)"
	}
	probeKept = append(probeKept, buffer[:cap(buffer)], unsafe.Slice(unsafe.StringData(value.Plain), len(value.Plain))) //nolint:gosec // The self-test only clears the ranges of this memory.
	for _, entry := range jsonV2Hooks {
		failed := probeFailure == entry.name || seen&entry.hook == 0
		switch entry.hook {
		case jsonV2HookFetch:
			failed = failed || !moved
		case jsonV2HookMakeString:
			failed = failed || heapranges.MayHaveTaint(stringData(value.Plain), uintptr(len(value.Plain)))
		}
		if failed {
			return entry.name
		}
	}
	return ""
}
