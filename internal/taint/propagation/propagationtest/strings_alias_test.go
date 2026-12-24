// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"strings"
	"testing"
	"unicode"
)

// Each function below converts a short byte slice to a string, and returns the result of a function that gives
// its input back when nothing changes. The compiler can build the string in the frame of the function only if
// it knows that the result cannot be that string.

//go:noinline
func upperOfBytes(b []byte) string { return strings.ToUpper(string(b)) }

//go:noinline
func lowerOfBytes(b []byte) string { return strings.ToLower(string(b)) }

//go:noinline
func mappedBytes(b []byte) string { return strings.Map(unicode.ToUpper, string(b)) }

// overwriteStack writes over the memory that the frames of the functions above used.
//
//go:noinline
func overwriteStack(depth int) int {
	var frame [512]byte
	for i := range frame {
		frame[i] = 'x'
	}
	if depth > 0 {
		return overwriteStack(depth-1) + int(frame[depth])
	}
	return int(frame[0])
}

// TestUnchangedResultOutlivesItsCaller checks that a result that is the input itself stays valid after the
// caller that made the input returns, with the hooks off and with the hooks on.
func TestUnchangedResultOutlivesItsCaller(t *testing.T) {
	check := func(state string) {
		t.Helper()
		for _, tc := range []struct {
			name string
			call func([]byte) string
			text string
		}{
			{"strings.ToUpper", upperOfBytes, "UPPER CASE 0123"},
			{"strings.ToLower", lowerOfBytes, "lower case 0123"},
			{"strings.Map", mappedBytes, "UPPER CASE 4567"},
		} {
			for range 100 {
				got := tc.call([]byte(tc.text))
				if overwriteStack(8) == 0 || got != tc.text {
					t.Fatalf("%s, %s: the result is %q after its caller returned, want %q", tc.name, state, got, tc.text)
				}
			}
		}
	}
	if !runChild(t) {
		check("taint tracking off")
		return
	}
	_, finish := textFixture(t)
	defer finish()
	check("taint tracking on")
}
