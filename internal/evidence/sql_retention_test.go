// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package evidence

import (
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/config"
)

func TestSQLDoesNotRetainCallerBuffer(t *testing.T) {
	redaction, limit := config.RedactionEnabled, config.TruncationMaxValue
	t.Cleanup(func() { config.RedactionEnabled, config.TruncationMaxValue = redaction, limit })
	config.RedactionEnabled = false
	config.TruncationMaxValue = 3
	large := strings.Repeat("x", 1<<20) + "select input" + strings.Repeat("y", 1<<20)
	query := large[1<<20 : (1<<20)+len("select input")]
	result, _, ok := BuildSQL(SQL{Query: query})
	if !ok || len(result.ValueParts) != 1 || result.ValueParts[0].Value != "sel" {
		t.Fatalf("result = %+v, ok = %t", result, ok)
	}
	start := uintptr(unsafe.Pointer(unsafe.StringData(large)))                     //nolint:gosec // The strings stay live through the comparison.
	part := uintptr(unsafe.Pointer(unsafe.StringData(result.ValueParts[0].Value))) //nolint:gosec // The strings stay live through the comparison.
	if part >= start && part < start+uintptr(len(large)) {
		t.Fatal("SQL evidence retains the caller buffer")
	}
	runtime.KeepAlive(large)
	runtime.KeepAlive(result)
}
