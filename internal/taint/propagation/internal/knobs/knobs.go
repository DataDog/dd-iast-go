// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package knobs exposes test hooks for the propagation wrappers.
package knobs

var (
	// Ready reports whether the io.ReadAll wrapper is on.
	Ready func() bool
	// FailSelfTest runs the self-test of io.ReadAll again with a forced failure.
	FailSelfTest func()
	// Claims returns the number of io.ReadAll calls that took an observer.
	Claims func() uint64
	// FreeObservers returns the number of observers that no io.ReadAll call holds.
	FreeObservers func() int
	// HoldObservers takes every free observer until release runs.
	HoldObservers func() (release func())
)
