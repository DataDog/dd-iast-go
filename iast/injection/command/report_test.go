// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package command_test

import (
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/iast/injection/command"
	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/spans"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	"github.com/DataDog/dd-iast-go/internal/testutil/sinktest"
	"github.com/DataDog/dd-iast-go/taint"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)

func TestReports(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	if os.Getenv("IAST_REPORT_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestReports$") //nolint:gosec // The test runs its own binary.
		cmd.Env = append(os.Environ(), "IAST_REPORT_CHILD=1", "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100")
		if dir := os.Getenv("DD_IAST_TEST_GOCOVERDIR"); dir != "" {
			cmd.Args = append(cmd.Args, "-test.gocoverdir="+dir)
		}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child: %v: %s", err, output)
		}
		return
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || !sinktest.TrackingSupported(runtime.GOOS, runtime.GOARCH, info.Settings) {
		t.Skip("tracking unsupported")
	}
	config.RequestSamplingPct = 100
	config.DeduplicationEnabled = false
	config.VulnerabilitiesPerRequest = 100
	mock := mocktracer.Start()
	defer mock.Stop()
	owner.WithSpan(context.Background(), nil)
	owner.WithSpan(context.Background(), func(*tracer.Span) {
		t.Error("unexpected owner before request")
	})
	request := httptest.NewRequest("GET", "http://example.test/", nil)
	span, ctx, finish := owner.WrapStartRequestSpan(request)
	defer finish(200, nil)
	value := strings.Clone("untrusted")
	if !taint.TaintString(ctx, value, taint.OriginHTTPRequestParameter, "input") {
		t.Fatal("could not label input")
	}
	before := telemetry.ExecutedSink.CommandInjection.Load()
	command.ReportCommand(ctx, "", nil)
	command.ReportCommand(ctx, "/bin/echo", []string{"clean"})
	command.ReportCommand(ctx, "/bin/echo", make([]string, 65537))
	command.ReportCommand(ctx, "/bin/echo", []string{"/bin/echo", value})
	command.ReportCommand(ctx, value, []string{value})
	command.ReportCommand(ctx, value, []string{"different"})
	if got := telemetry.ExecutedSink.CommandInjection.Load() - before; got != 6 {
		t.Fatalf("command sink executions = %d, want 6", got)
	}
	otherSpan := tracer.StartSpan("other")
	defer otherSpan.Finish()
	defer spans.Finished(otherSpan)
	otherOwner := owner.Start(otherSpan, otherSpan.Context().SpanID())
	if otherOwner == heapranges.NoOwner {
		t.Fatal("could not start second owner")
	}
	heapranges.SetGoroutineOwner(otherOwner)
	defer heapranges.SetGoroutineOwner(heapranges.NoOwner)
	command.ReportCommand(context.Background(), value, []string{value})
	otherAnn := spans.AnnotationFor(otherSpan)
	otherAnn.RLock()
	otherCount := len(otherAnn.Vulnerabilities)
	otherAnn.RUnlock()
	if otherCount != 0 {
		t.Fatalf("foreign source produced %d findings", otherCount)
	}
	ann := spans.AnnotationFor(span)
	ann.RLock()
	findings := append([]model.Vulnerability(nil), ann.Vulnerabilities...)
	ann.RUnlock()
	if len(findings) != 3 {
		t.Fatalf("findings = %+v, want 3", findings)
	}
	for _, finding := range findings {
		if finding.Type != constants.VulnerabilityTypeCommandInjection {
			t.Fatalf("finding type = %v, want command injection", finding.Type)
		}
	}
	spans.Finished(otherSpan)
	heapranges.SetGoroutineOwner(otherOwner) // The handle is now stale.
	dropped := telemetry.TaintDropped[telemetry.OwnerStale].Load()
	command.ReportCommand(context.Background(), "/bin/echo", []string{"/bin/echo", "clean"})
	if got := telemetry.TaintDropped[telemetry.OwnerStale].Load() - dropped; got != 0 {
		t.Fatalf("a clean call with a stale owner counted %d dropped taint operations", got)
	}
	command.ReportCommand(context.Background(), "/bin/echo", []string{"/bin/echo", value})
	if got := telemetry.TaintDropped[telemetry.OwnerStale].Load() - dropped; got != 1 {
		t.Fatalf("a tainted call with a stale owner counted %d dropped taint operations, want 1", got)
	}
}

func TestReportsWithoutOwner(t *testing.T) {
	command.ReportCommand(context.Background(), "clean", nil)
}
