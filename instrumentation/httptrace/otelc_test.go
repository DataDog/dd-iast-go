// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package httptrace

import (
	"os"
	"strings"
	"testing"
)

func TestOtelcRuleRequiresSupportedVersion(t *testing.T) {
	rules, err := os.ReadFile("otelc.yml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rules), "\nversion: v1.3.0\n") {
		t.Fatal("HTTP rules must require otelc v1.3.0")
	}
}
