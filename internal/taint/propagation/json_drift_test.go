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

// TestJSONDrift fails when a function of the first implementation of encoding/json that the wrappers hook, or
// one whose behavior they rely on, changes. The wrappers find the bytes that refill moves from the state of
// the decoder, and the output bytes of each escape from the text of the token.
func TestJSONDrift(t *testing.T) {
	if !supportedMinor() {
		t.Skipf("unsupported Go version %s", runtimeVersion())
	}
	minor := ""
	for _, candidate := range supportedMinors {
		if strings.HasPrefix(runtimeVersion(), candidate) {
			minor = candidate
		}
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	got := functionHashes(t, strings.TrimSpace(string(root)), "encoding/json",
		"Decoder.refill", "unquoteBytes", "decodeState.valueQuoted", "decodeState.literalStore", "decodeState.unmarshal",
		// These have no hook. readValue calls refill until the buffer has a complete value; unquote and
		// literalInterface make the strings of a value with no static type; getu4 reads the escapes that the
		// wrapper of unquoteBytes reads again.
		"Decoder.readValue", "unquote", "decodeState.literalInterface", "getu4")
	path := filepath.Join("testdata", "json-"+minor+".golden")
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
		t.Errorf("a function of encoding/json changed for %s:\n%s\nwant:\n%s", minor, got, want)
	}
}
