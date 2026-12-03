// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"runtime"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestGoroutineOwnerWord(t *testing.T) {
	owner := heapranges.OwnerOf(3, 7)
	if !build.Instrumented() {
		heapranges.SetGoroutineOwner(owner)
		heapranges.SetGoroutineToken(9)
		if heapranges.GoroutineOwner() != heapranges.NoOwner || heapranges.TakeGoroutineToken(9) {
			t.Fatal("unwoven goroutine word is not empty")
		}
		return
	}

	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)
	defer heapranges.SetGoroutineOwner(heapranges.NoOwner)
	defer heapranges.SetGoroutineToken(0)

	heapranges.SetGoroutineOwner(owner)
	heapranges.SetGoroutineToken(9)
	if got := heapranges.GoroutineOwner(); got != owner {
		t.Fatalf("owner = %v, want %v", got, owner)
	}
	if heapranges.TakeGoroutineToken(10) || !heapranges.TakeGoroutineToken(9) {
		t.Fatal("the token was not preserved for its matching function")
	}
	heapranges.SetGoroutineToken(9)
	heapranges.SetGoroutineOwner(owner)
	if !heapranges.TakeGoroutineToken(9) || heapranges.GoroutineOwner() != owner {
		t.Fatal("setting the owner changed the token or owner")
	}
	heapranges.SetGoroutineToken(9)

	for i := 0; i < 1000; i++ {
		result := make(chan bool, 1)
		go func() {
			clean := heapranges.GoroutineOwner() == heapranges.NoOwner && !heapranges.TakeGoroutineToken(9)
			heapranges.SetGoroutineOwner(owner)
			heapranges.SetGoroutineToken(9)
			result <- clean
		}()
		if !<-result {
			t.Fatalf("goroutine %d inherited an owner or token", i)
		}
	}
	if heapranges.GoroutineOwner() != owner || !heapranges.TakeGoroutineToken(9) {
		t.Fatal("another goroutine changed the current goroutine word")
	}
}
