// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build !(goexperiment.jsonv2 && go1.27)

package otelc_test

import "testing"

// jsonV2ParityScenarios returns no scenario: the build does not have the package encoding/json/v2.
func jsonV2ParityScenarios(func(t *testing.T, value string) request) []parityScenario { return nil }
