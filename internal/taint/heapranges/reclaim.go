// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"sync"
	"sync/atomic"
)

var (
	reclaimMutex sync.Mutex
	// +checklocks:reclaimMutex
	reclaimBatchState       [1024]uint32
	reclaimPaused           atomic.Bool
	runtimeTakeReclaimBatch func(*[1024]uint32)
	runtimeReclaimBatch     func(*[1024]uint32)
)

func reclaimOnce() {
	if runtimeTakeReclaimBatch == nil || runtimeReclaimBatch == nil {
		return
	}
	reclaimMutex.Lock()
	defer reclaimMutex.Unlock()
	runtimeTakeReclaimBatch(&reclaimBatchState)
	runtimeReclaimBatch(&reclaimBatchState)
}
