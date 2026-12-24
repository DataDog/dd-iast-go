// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package testcontrol_test

import (
	"testing"

	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/testcontrol"
)

func TestReadersReady(t *testing.T) {
	ready := knobs.ReadersReady
	t.Cleanup(func() { knobs.ReadersReady = ready })

	knobs.ReadersReady = nil
	if testcontrol.ReadersReady() {
		t.Error("the reader wrappers are on in a program that has none")
	}
	for _, tc := range []struct{ bufio, bytes, strings, want bool }{
		{true, true, true, true},
		{false, true, true, false},
		{true, false, true, false},
		{true, true, false, false},
	} {
		knobs.ReadersReady = func() (bool, bool, bool) { return tc.bufio, tc.bytes, tc.strings }
		if got := testcontrol.ReadersReady(); got != tc.want {
			t.Errorf("bufio %t, bytes %t, strings %t: ready %t, want %t", tc.bufio, tc.bytes, tc.strings, got, tc.want)
		}
	}
}
