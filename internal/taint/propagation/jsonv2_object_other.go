// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build !(goexperiment.jsonv2 && go1.27)

package propagation

// The build has no supported second implementation of encoding/json: its wrappers stay off.
func probeJSONV2Object() error { return nil }
