// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"fmt"
	"runtime"
	"time"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/internal/knobs"
)

func exerciseFailedProbeWorker(initialMapped uint64) string {
	if knobs.MappedByOS == nil || knobs.RecordCounts == nil || knobs.QueueEntry == nil {
		return "worker inspection unavailable"
	}
	runtime.GOMAXPROCS(3)
	time.Sleep(100 * time.Millisecond)
	_, _, recycled := knobs.RecordCounts()
	mapped, queue := knobs.MappedByOS(), knobs.QueueEntry(2)
	if mapped != initialMapped || recycled != 0 || queue != 0 {
		return fmt.Sprintf("worker ran after failure: mapped=%d/%d recycled=%d queue=%d", mapped, initialMapped, recycled, queue)
	}
	return ""
}
