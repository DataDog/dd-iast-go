// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build goexperiment.jsonv2 && go1.27

package propagation

import jsonv2 "encoding/json/v2"

// jsonProbeObject has a field with no static type. The self-test does not decode into a type that the
// application can also use: the check of a destination type keeps its answers.
type jsonProbeObject struct{ Value any }

// probeJSONV2Object decodes an object into a value with no static type, for the self-test. Only the functions
// of encoding/json/v2 use unmarshalObjectAny: the functions of encoding/json decode such an object as a map.
func probeJSONV2Object() error {
	var object jsonProbeObject
	return jsonv2.Unmarshal([]byte(`{"Value":{"key":"value"}}`), &object)
}
