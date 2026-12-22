// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package overhead_test

import (
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
)

func TestTaintLossSince(t *testing.T) {
	tracked := taintLoss{tracking: true}
	dropped := tracked
	dropped.drops[telemetry.TaintSetRefused] = 2
	writes := tracked
	writes.drops[len(telemetry.TaintDropped)] = 1
	lost := tracked
	lost.lostBytes = 128
	tests := []struct {
		name        string
		before, now taintLoss
		drops, lost uint64
		want        string
	}{
		{name: "no loss", before: tracked, now: tracked},
		{name: "dropped label", before: tracked, now: dropped, drops: 2, want: "2 labels dropped (set_refused=2), 0 bytes of taint memory lost"},
		{name: "dropped write of the runtime", before: tracked, now: writes, drops: 1, want: "1 labels dropped (runtime_writes=1), 0 bytes of taint memory lost"},
		{name: "lost memory", before: tracked, now: lost, lost: 128, want: "0 labels dropped (), 128 bytes of taint memory lost"},
		{name: "taint tracking stopped", before: tracked, now: taintLoss{}, want: "taint tracking stopped"},
		{name: "taint tracking stopped after a drop", before: tracked, now: taintLoss{drops: dropped.drops}, drops: 2, want: "taint tracking stopped"},
		{name: "process with no taint tracking", before: taintLoss{}, now: taintLoss{}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			drops, lostBytes, description := test.before.since(test.now)
			if drops != test.drops || lostBytes != test.lost || description != test.want {
				t.Fatalf("since() = %d, %d, %q; want %d, %d, %q", drops, lostBytes, description, test.drops, test.lost, test.want)
			}
		})
	}
}

// rejection records the failure of a setup step, in place of the benchmark that calls it.
type rejection struct {
	testing.TB
	message string
}

func (r *rejection) Helper() {}

func (r *rejection) Fatal(arguments ...any) {
	r.message, _ = arguments[0].(string)
}

// TestSetupLossRejectsTheSample gives the setup step of a workload the losses of a process: the step must
// reject the sample when a label is dropped during it, and when taint tracking stops during it.
func TestSetupLossRejectsTheSample(t *testing.T) {
	read := readTaintLoss
	t.Cleanup(func() { readTaintLoss = read })
	tests := []struct {
		name string
		step func(*taintLoss)
		want string
	}{
		{name: "no loss", step: func(*taintLoss) {}},
		{name: "dropped label", step: func(loss *taintLoss) { loss.drops[telemetry.TaintSetRefused]++ }, want: "1 labels dropped (set_refused=1)"},
		{name: "taint tracking stopped", step: func(loss *taintLoss) { loss.tracking = false }, want: "taint tracking stopped"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			process := taintLoss{tracking: true}
			readTaintLoss = func() taintLoss { return process }
			sample := &rejection{TB: t}
			withoutLoss(sample, func() { test.step(&process) })
			if (test.want == "") != (sample.message == "") || !strings.Contains(sample.message, test.want) {
				t.Fatalf("the setup step failed with %q, want a failure with %q", sample.message, test.want)
			}
		})
	}
}
