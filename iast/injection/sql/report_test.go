// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sql_test

import (
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/iast/injection/sql"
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
	before := telemetry.ExecutedSink.SqlInjection.Load()
	sql.ReportSQL(ctx, "", 0)
	sql.ReportSQL(ctx, "select 1", 0)
	sql.ReportSQL(ctx, value, 0)
	if got := telemetry.ExecutedSink.SqlInjection.Load() - before; got != 3 {
		t.Fatalf("SQL sink executions = %d, want 3", got)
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
	sql.ReportSQL(context.Background(), value, 0)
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
	if len(findings) != 1 || findings[0].Type != constants.VulnerabilityTypeSqlInjection {
		t.Fatalf("findings = %+v, want 1 SQL injection", findings)
	}
	spans.Finished(otherSpan)
	heapranges.SetGoroutineOwner(otherOwner) // The handle is now stale.
	dropped := telemetry.TaintDropped[telemetry.OwnerStale].Load()
	sql.ReportSQL(context.Background(), "select 1", 0)
	if got := telemetry.TaintDropped[telemetry.OwnerStale].Load() - dropped; got != 0 {
		t.Fatalf("a clean call with a stale owner counted %d dropped taint operations", got)
	}
	sql.ReportSQL(context.Background(), value, 0)
	if got := telemetry.TaintDropped[telemetry.OwnerStale].Load() - dropped; got != 1 {
		t.Fatalf("a tainted call with a stale owner counted %d dropped taint operations, want 1", got)
	}
}

func TestReportsWithoutOwner(t *testing.T) {
	sql.ReportSQL(context.Background(), "clean", 0)
}
