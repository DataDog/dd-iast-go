// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"sync"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
)

var (
	breakerReport      sync.Once
	runtimeGateState   func() uint32
	runtimeTripPending func() bool
)

// Trip stops heap taint tracking for the rest of the process.
func Trip(reason string) {
	if runtimeGateCAS == nil {
		return
	}
	if runtimeGateCAS(0, 3) || runtimeGateCAS(1, 3) {
		reportBreakerOnce(reason)
	}
}

// Recover trips the breaker when deferred analysis code panics.
func Recover(reason string) {
	if recover() != nil {
		Trip(reason)
	}
}

func reportBreakerOnce(reason string) {
	breakerReport.Do(func() {
		telemetry.HeapTaintTrips.Add(1)
		reportBreaker(reason)
	})
}
