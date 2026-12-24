// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build goexperiment.jsonv2 && go1.27

package otelc_test

import (
	jsonv2 "encoding/json/v2"
	"io"
	"net/http"
	"testing"
)

// jsonV2ParityScenarios returns the scenarios that call the package encoding/json/v2, which only a build with
// the second implementation of encoding/json has. Their findings have their own golden file.
func jsonV2ParityScenarios(document func(t *testing.T, value string) request) []parityScenario {
	const golden = "tool-parity-findings-jsonv2.golden"
	return []parityScenario{
		{name: "json v2/UnmarshalRead", golden: golden, request: document, handle: func(r *http.Request, sink func(string)) error {
			var decoded struct{ Name, Note string }
			err := jsonv2.UnmarshalRead(r.Body, &decoded, jsonv2.MatchCaseInsensitiveNames(true))
			sink(decoded.Name + "|" + decoded.Note)
			return err
		}},
		{name: "json v2/Unmarshal", golden: golden, request: document, handle: func(r *http.Request, sink func(string)) error {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				return err
			}
			var decoded map[string]any
			err = jsonv2.Unmarshal(raw, &decoded)
			name, _ := decoded["name"].(string)
			note, _ := decoded["note"].(string)
			sink(name + "|" + note)
			return err
		}},
	}
}
