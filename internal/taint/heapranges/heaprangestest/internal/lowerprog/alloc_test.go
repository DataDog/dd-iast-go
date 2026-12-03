// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import "testing"

var allocationControl *byte

//go:noinline
func allocateControl() { allocationControl = new(byte) }

func TestAllocationSamples(t *testing.T) {
	clean := measureAllocations(func() {})
	if clean.Allocs != 0 || clean.Bytes != 0 {
		t.Fatalf("empty operation: %+v", clean)
	}
	allocated := measureAllocations(allocateControl)
	if allocated.Allocs < 1 || allocated.Bytes == 0 {
		t.Fatalf("allocation control: %+v", allocated)
	}
}

func TestAllocationSamplesIgnoreIntermittentOtherGoroutineWork(t *testing.T) {
	start := make(chan struct{})
	done := make(chan struct{})
	go func() {
		for range start {
			allocateControl()
			done <- struct{}{}
		}
	}()
	defer close(start)
	calls := 0
	result := measureAllocations(func() {
		calls++
		if calls <= 101 {
			start <- struct{}{}
			<-done
		}
	})
	if result.Allocs != 0 || result.Bytes != 0 {
		t.Fatalf("intermittent background work: %+v", result)
	}
}

func TestAllocationCounterIncludesOtherGoroutines(t *testing.T) {
	start := make(chan struct{})
	done := make(chan struct{})
	go func() {
		for range start {
			allocateControl()
			done <- struct{}{}
		}
	}()
	defer close(start)
	allocs := testing.AllocsPerRun(100, func() {
		start <- struct{}{}
		<-done
	})
	if allocs < 1 {
		t.Fatalf("other goroutine allocation was not counted: %v", allocs)
	}
}
