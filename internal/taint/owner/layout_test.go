// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"reflect"
	"strconv"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner/internal/knobs"
)

func TestServerSpanLayoutCheck(t *testing.T) {
	if !tracerLayout.valid {
		t.Fatal("tracer span layout did not match")
	}
	if findSpanLayout(reflect.TypeOf(struct{ mu int }{})).valid {
		t.Fatal("invalid layout accepted")
	}
}

func TestTripClosesClaimedOwners(t *testing.T) {
	clearTestHooks(t)
	for pause := 1; pause <= 5; pause++ {
		t.Run(strconv.Itoa(pause), func(t *testing.T) {
			backend := fake()
			table := newTable(1, backend.backend())
			reached, resume, done := make(chan struct{}), make(chan struct{}), make(chan heapranges.Owner, 1)
			knobs.StartStep = func(step int) {
				if step == pause {
					close(reached)
					<-resume
				}
			}
			go func() { done <- table.start(42) }()
			<-reached
			backend.enabled.Store(false)
			if pause >= 3 {
				table.finish(42)
			}
			close(resume)
			owner := <-done
			knobs.StartStep = nil
			if owner != heapranges.NoOwner {
				table.finish(42)
			}
			wantEnds := int64(0)
			if pause >= 4 {
				wantEnds = 1
			}
			if table.busy.Load() != 0 || table.slots[0].state.Load() != 2 || backend.ends.Load() != wantEnds {
				t.Fatalf("busy=%d state=%d ends=%d want=%d", table.busy.Load(), table.slots[0].state.Load(), backend.ends.Load(), wantEnds)
			}
		})
	}
	for _, pin := range []bool{false, true} {
		backend := fake()
		table := newTable(1, backend.backend())
		owner := table.start(42)
		if pin && table.pin(owner) == nil {
			t.Fatal("could not pin owner")
		}
		backend.enabled.Store(false)
		table.finish(42)
		if pin {
			table.unpin(owner)
		}
		if table.busy.Load() != 0 || backend.ends.Load() != 1 {
			t.Fatal("tripped owner was not cleaned")
		}
	}
}
