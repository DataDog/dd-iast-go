// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package taint

import (
	"context"
	"testing"
)

func TestTaintAPIWhenNotWoven(t *testing.T) {
	ctx := context.Background()
	s := "not woven"
	b := []byte(s)
	if TaintString(ctx, s, OriginHTTPRequestQuery, "") || TaintBytes(ctx, b, OriginHTTPRequestBody, "") || IsTaintedString(ctx, s) || IsTaintedBytes(ctx, b) {
		t.Fatal("taint was enabled without instrumentation")
	}
}
