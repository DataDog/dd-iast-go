// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package testcontrol gives tests outside the propagation packages the controls of the text wrappers that they
// need. It is for tests only: production code must not import it.
package testcontrol

import "github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"

// FmtReady reports whether the fmt wrappers are on.
func FmtReady() bool { return knobs.FmtReady != nil && knobs.FmtReady() }

// ScannedBytes returns the number of input bytes that the mapped wrappers read again.
func ScannedBytes() uint64 {
	if knobs.ScannedBytes == nil {
		return 0
	}
	return knobs.ScannedBytes()
}

// FailFmtAnalysis makes the range work of the fmt wrappers panic at its n-th next call. 0 stops it.
func FailFmtAnalysis(n int64) {
	if knobs.FailFmtAnalysis != nil {
		knobs.FailFmtAnalysis(n)
	}
}
