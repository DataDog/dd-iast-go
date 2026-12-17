// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestJSONV2Drift fails when a function of the second implementation of encoding/json that the wrappers hook,
// or one whose behavior they rely on, changes. The wrappers find the bytes that fetch moves, and the array that
// it reads into, from the state of the decoder, with the rule of fetch for a larger array. They find the output
// bytes of each escape from the text of the token.
func TestJSONV2Drift(t *testing.T) {
	if !minorIn(jsonV2Minors[:]) {
		t.Skipf("no drift golden of the second implementation of encoding/json for %s", runtimeVersion())
	}
	minor := ""
	for _, candidate := range jsonV2Minors {
		if strings.HasPrefix(runtimeVersion(), candidate) {
			minor = candidate
		}
	}
	output, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	root := strings.TrimSpace(string(output))
	got := functionHashes(t, root, "encoding/json/jsontext",
		"decoderState.fetch", "Decoder.ReadValue", "Decoder.UnreadBuffer",
		// These have no hook. The functions of the json packages call the ReadValue method of the state with no
		// hook; invalidatePreviousRead writes 1 byte of a value that the decoder gave; reset and the 2 functions
		// of the pools give a decoder its buffer and its reader.
		"decoderState.ReadValue", "decodeBuffer.invalidatePreviousRead", "decoderState.reset", "Decoder.Reset",
		"getBufferedDecoder", "getStreamingDecoder") +
		functionHashes(t, root, "encoding/json/internal/jsonwire", "AppendUnquote",
			// UnquoteMayCopy gives a part of its input for a string with no escape.
			"UnquoteMayCopy") +
		functionHashes(t, root, "encoding/json/v2", "makeString", "Unmarshal", "unmarshalObjectAny",
			// unmarshalDecode runs the unmarshal functions of the options. unmarshalValueAny makes each string of
			// a value with no static type with makeString.
			"unmarshalDecode", "unmarshalValueAny") +
		// The first implementation has functions with the same names, in other files.
		functionHashesOfFiles(t, root, "encoding/json", func(file string) bool { return strings.HasPrefix(file, "v2_") },
			"Decoder.Decode",
			// NewDecoder hides a bytes.Buffer from the jsontext decoder; Buffered and Unmarshal call the hooked
			// functions.
			"NewDecoder", "Decoder.Buffered", "Unmarshal")
	path := filepath.Join("testdata", "jsonv2-"+minor+".golden")
	if *updateDriftGoldens {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // The path is derived from a fixed Go version list.
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("a function of the second implementation of encoding/json changed for %s:\n%s\nwant:\n%s", minor, got, want)
	}
}
