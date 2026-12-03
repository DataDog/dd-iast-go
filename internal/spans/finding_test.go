// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package spans

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/stretchr/testify/require"
)

func TestReservationsBoundConcurrentFindings(t *testing.T) {
	quota, dedup := config.VulnerabilitiesPerRequest, config.DeduplicationEnabled
	t.Cleanup(func() { config.VulnerabilitiesPerRequest, config.DeduplicationEnabled = quota, dedup })
	config.VulnerabilitiesPerRequest, config.DeduplicationEnabled = 2, false
	ann := &Annotation{Sampled: true}
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for i := int32(0); i < 64; i++ {
		wg.Add(1)
		go func(i int32) {
			defer wg.Done()
			if ann.ReserveFinding(i) {
				admitted.Add(1)
			}
		}(i)
	}
	wg.Wait()
	require.EqualValues(t, 2, admitted.Load())
	ann.closed.Store(true)
	ann.RLock()
	hashes := make([]int32, 0, len(ann.reservations))
	for hash := range ann.reservations {
		hashes = append(hashes, hash)
	}
	ann.RUnlock()
	for _, hash := range hashes {
		require.False(t, ann.CommitFinding(hash, model.Vulnerability{}, nil))
	}
	ann.RLock()
	defer ann.RUnlock()
	require.Zero(t, ann.reservationCount)
}
