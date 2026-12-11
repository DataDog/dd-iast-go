// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"crypto/des" //nolint:gosec // Deliberately exercise weak cipher detection.
	"crypto/md5" //nolint:gosec // Deliberately exercise weak hash detection.
	"fmt"
	"net/http"
	"runtime"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/config/loader"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// switchMode is a setting of the 2 variables that turn IAST and taint tracking on and off.
type switchMode struct {
	name string
	env  []string
	// iast and tracking tell what the setting must give.
	iast, tracking bool
}

var (
	// offByDefault has none of the 2 variables.
	offByDefault  = switchMode{name: "default", env: []string{"-DD_IAST_ENABLED", "-DD_IAST_TAINT_TRACKING_ENABLED"}, iast: true}
	trackingOff   = switchMode{name: "tracking-off", env: []string{"-DD_IAST_ENABLED", "DD_IAST_TAINT_TRACKING_ENABLED=false"}, iast: true}
	iastOff       = switchMode{name: "iast-off", env: []string{"DD_IAST_ENABLED=false", "DD_IAST_TAINT_TRACKING_ENABLED=true"}}
	trackingOnSet = switchMode{name: "tracking-on", env: []string{"-DD_IAST_ENABLED", "DD_IAST_TAINT_TRACKING_ENABLED=true"}, iast: true, tracking: true}
)

const switchRequests = 20

func runSwitchModes(t *testing.T, modes ...switchMode) {
	t.Helper()
	mode := childMode(t)
	if mode == "" {
		for _, m := range modes {
			// A request has 3 findings when taint tracking is on.
			runChild(t, m.name, append([]string{"DD_IAST_REDACTION_ENABLED=false", "DD_IAST_VULNERABILITIES_PER_REQUEST=5"}, m.env...)...)
		}
		return
	}
	for _, m := range modes {
		if m.name == mode {
			checkSwitchMode(t, m)
			return
		}
	}
	t.Fatalf("unknown mode %q", mode)
}

// checkSwitchMode runs in the child process. It sends the request data of each source kind to the SQL sink, in
// requests that also use a weak hash and a weak cipher.
func checkSwitchMode(t *testing.T, mode switchMode) {
	t.Helper()
	// The package of the common checks, which this test binary links, turns IAST on when it starts. The variable
	// decides again, as it does in an application.
	config.Enabled = loader.BoolFromEnv(loader.Observer{}, config.EnvVarEnabled, true)
	if config.Enabled != mode.iast || heapranges.Enabled() != mode.tracking {
		t.Fatalf("IAST enabled %t and taint tracking enabled %t, want %t and %t", config.Enabled, heapranges.Enabled(), mode.iast, mode.tracking)
	}
	db := sourcesDB(t)
	var failed problems
	mux := sourceKindMux(db, &failed, func(r *http.Request) {
		_ = md5.Sum([]byte("weak"))                                           //nolint:gosec // Deliberately exercise weak hash detection.
		if _, err := des.NewCipher(make([]byte, des.BlockSize)); err != nil { //nolint:gosec // Deliberately exercise weak cipher detection.
			failed.add("%s: %v", r.Header.Get("X-Case"), err)
		}
	})
	a := startAgent(t, true)
	type sentRequest struct {
		name, value string
		kind        sourceKind
	}
	var requests []sentRequest
	servers := transports(t, mux)
	// The first request of each server makes the runtime take memory for the connection. The measure starts
	// after it.
	for _, tr := range servers {
		tr.do(t, request{target: "/kind/query-get?id=first-request", headers: map[string]string{"X-Case": tr.name + "/first/query-get"}})
	}
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	for _, tr := range servers {
		for _, kind := range sourceKinds {
			for i := range switchRequests {
				value := fmt.Sprintf("%s-value-%s-%d", kind.name, tr.name, i)
				name := fmt.Sprintf("%s/%d/%s", tr.name, i, kind.name)
				r := kind.request(value)
				if r.headers == nil {
					r.headers = map[string]string{}
				}
				r.headers["X-Case"] = name
				tr.do(t, r)
				requests = append(requests, sentRequest{name, value, kind})
			}
		}
	}
	failed.check(t)

	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	mapped := heapranges.ReadMemoryStats().MappedBytes
	if mode.tracking {
		if mapped < 1<<20 {
			t.Errorf("%d bytes of taint memory are mapped, want 1 MiB or more", mapped)
		}
	} else {
		// One block of taint memory has 1 MiB.
		if growth := int64(after.OtherSys) - int64(before.OtherSys); mapped != 0 || growth >= 1<<20 { //nolint:gosec // The sizes are far below the limit of the type.
			t.Errorf("%d bytes of taint memory are mapped, and the other system memory of the runtime grew by %d bytes", mapped, growth)
		}
		for origin, counter := range telemetry.ExecutedSource.Each {
			if count := counter.Load(); count != 0 {
				t.Errorf("%d sources of %v ran", count, origin)
			}
		}
		if sql, command, bound := telemetry.ExecutedSink.SqlInjection.Load(), telemetry.ExecutedSink.CommandInjection.Load(), telemetry.TaintedRequests.Load(); sql != 0 || command != 0 || bound != 0 {
			t.Errorf("%d SQL sinks and %d command sinks ran, and %d requests got an owner", sql, command, bound)
		}
	}

	sent := a.finishedSpans(t)
	for _, request := range requests {
		span := spanOf(t, sent, request.name)
		event, reported := span.event(t)
		if !mode.iast {
			if reported {
				t.Errorf("%s: the span has an IAST event: %+v", request.name, event)
			}
			continue
		}
		for _, kind := range []constants.VulnerabilityType{constants.VulnerabilityTypeWeakHash, constants.VulnerabilityTypeWeakCipher} {
			if findings := findingsOf(event, kind); len(findings) != 1 {
				t.Errorf("%s: %d findings of %v, want 1", request.name, len(findings), kind)
			}
		}
		if !mode.tracking {
			checkNoFinding(t, request.name, span, constants.VulnerabilityTypeSqlInjection)
			if len(event.Sources) != 0 {
				t.Errorf("%s: the event has sources: %+v", request.name, event.Sources)
			}
			continue
		}
		checkFinding(t, request.name, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+request.value+querySuffix,
			taintedPart{value: request.value, origin: request.kind.origin, name: request.kind.source, source: request.value})
	}
}

func TestOffByDefault(t *testing.T) {
	runSwitchModes(t, offByDefault, trackingOnSet)
}

func TestKillSwitch(t *testing.T) {
	runSwitchModes(t, trackingOff, iastOff, trackingOnSet)
}
