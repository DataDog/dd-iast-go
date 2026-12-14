// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// TestReaderSelfTestNeedsALabel checks the start of the reader wrappers when the runtime has no free record: a
// self-test cannot label its value, so the wrappers of each package stay off, and the log gives the reason.
func TestReaderSelfTestNeedsALabel(t *testing.T) {
	if !runChild(t) {
		for _, pkg := range []string{"bufio", "bytes.Reader", "strings.Reader"} {
			if logged := pkg + " taint propagation disabled: self-test: the hook of " + pkg + " (label) does not work"; strings.Count(childOutput, logged) != 1 {
				t.Errorf("the child logged %q %d times:\n%s", logged, strings.Count(childOutput, logged), childOutput)
			}
		}
		return
	}
	restore := testcontrol.ExhaustRecords()
	knobs.RestartReaders("")
	bufio, bytes, strings := knobs.ReadersReady()
	restore()
	if bufio || bytes || strings {
		t.Errorf("no free record: wrappers on: bufio %v, bytes %v, strings %v", bufio, bytes, strings)
	}
	if !restartReaders() {
		t.Fatal("the self-tests fail when the runtime has free records again")
	}
}

// TestReaderSelfTestStopsWhenItsRangeWorkFails checks the start of the reader wrappers when the range work of a
// hook panics during a self-test: no package has its wrappers on.
func TestReaderSelfTestStopsWhenItsRangeWorkFails(t *testing.T) {
	if !runChild(t) {
		// The failure stops taint tracking: the self-test of bufio finds no range, and the next ones cannot label
		// their value.
		for _, logged := range []string{
			"heap taint tracking stopped: readers: copy of the taint ranges",
			"bufio taint propagation disabled: self-test: the hook of (*bufio.Reader).Read does not work",
			"bytes.Reader taint propagation disabled: self-test: ",
			"strings.Reader taint propagation disabled: self-test: ",
		} {
			if strings.Count(childOutput, logged) != 1 {
				t.Errorf("the child logged %q %d times:\n%s", logged, strings.Count(childOutput, logged), childOutput)
			}
		}
		return
	}
	knobs.FailReaderAnalysis(1)
	knobs.RestartReaders("")
	if knobs.PendingReaderFailure() != 0 {
		t.Fatal("the self-tests did no range work")
	}
	if bufio, bytes, strings := knobs.ReadersReady(); bufio || bytes || strings {
		t.Errorf("a failure of the range work: wrappers on: bufio %v, bytes %v, strings %v", bufio, bytes, strings)
	}
}
