// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package suite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/spans"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	"github.com/DataDog/dd-iast-go/taint"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type injectionConnector struct{}
type injectionConn struct{}

func (injectionConnector) Connect(context.Context) (driver.Conn, error) { return injectionConn{}, nil }
func (injectionConnector) Driver() driver.Driver                        { return nil }
func (injectionConn) Prepare(string) (driver.Stmt, error)               { return nil, driver.ErrSkip }
func (injectionConn) Close() error                                      { return nil }
func (injectionConn) Begin() (driver.Tx, error)                         { return nil, driver.ErrSkip }
func (injectionConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}

func sqlInjectionSink(ctx context.Context, value string) {
	db := sql.OpenDB(injectionConnector{})
	defer func() { _ = db.Close() }()
	_, _ = db.ExecContext(ctx, "SELECT "+value) //nolint:gosec // The check passes an untrusted query.
}

func commandInjectionSink(_ context.Context, value string) {
	// The hook runs before the program is looked up: no program starts.
	_ = exec.Command("/does-not-exist/suite", value).Start() //nolint:gosec // The check passes an untrusted command argument.
}

// checkInjection checks that a sink reports tainted request data, and that a
// setup without the injection detections reports nothing. Taint tracking is
// off by default and is set when the process starts, so the check runs the test
// binary again with taint tracking on.
func checkInjection(t *testing.T, cfg Config, typ constants.VulnerabilityType, executed interface{ Load() uint64 }, sink func(context.Context, string), function string) {
	requireInstrumented(t)
	if os.Getenv("IAST_SUITE_INJECTION_CHILD") != "1" {
		name := "^" + strings.ReplaceAll(t.Name(), "/", "$/^") + "$"
		cmd := exec.Command(os.Args[0], "-test.run="+name, "-test.v") //nolint:gosec // The test runs its own binary.
		cmd.Env = append(os.Environ(), "IAST_SUITE_INJECTION_CHILD=1", "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true")
		output, err := cmd.CombinedOutput()
		require.NoErrorf(t, err, "child: %s", output)
		require.Containsf(t, string(output), "injection check: done", "the child did not run the check: %s", output)
		return
	}

	mock := mocktracer.Start()
	defer mock.Stop()
	span, ctx, finish := owner.WrapStartRequestSpan(httptest.NewRequest(http.MethodGet, "http://example.test/", nil))
	const input = "untrusted-input"
	value := strings.Clone(input)
	require.True(t, taint.TaintString(ctx, value, taint.OriginHTTPRequestParameter, "input"), "the input could not be tainted")
	before := executed.Load()
	sink(ctx, value)
	ann := spans.AnnotationFor(span)
	ann.RLock()
	findings := append([]model.Vulnerability(nil), ann.Vulnerabilities...)
	sources := append([]model.Source(nil), ann.Sources...)
	ann.RUnlock()
	finish(http.StatusOK, nil)
	t.Log("injection check: done")

	if !cfg.Cipher {
		assert.Empty(t, findings, "a setup without the injection detections reported a finding")
		assert.Equal(t, before, executed.Load(), "count of executed sinks")
		return
	}
	require.Len(t, findings, 1)
	finding := findings[0]
	assert.Equal(t, typ, finding.Type)
	assert.Equal(t, before+1, executed.Load(), "count of executed sinks")
	require.NotNil(t, finding.Location)
	assert.Equal(t, pkgPath+"."+function, finding.Location.Method, "the location is the caller of the sink")
	require.Len(t, sources, 1)
	assert.Equal(t, constants.OriginHttpRequestParameter, sources[0].Origin)
	assert.Equal(t, "input", sources[0].Name)
	require.NotNil(t, finding.Evidence)
	var tainted []model.ValuePart
	for _, part := range finding.Evidence.ValueParts {
		if part.SourceIndex != nil {
			tainted = append(tainted, part)
		}
	}
	require.Len(t, tainted, 1, "evidence: %+v", finding.Evidence)
	assert.Equal(t, 0, *tainted[0].SourceIndex)
}

func checkSQLInjection(t *testing.T, cfg Config) {
	checkInjection(t, cfg, constants.VulnerabilityTypeSqlInjection, &telemetry.ExecutedSink.SqlInjection, sqlInjectionSink, "sqlInjectionSink")
}

func checkCommandInjection(t *testing.T, cfg Config) {
	checkInjection(t, cfg, constants.VulnerabilityTypeCommandInjection, &telemetry.ExecutedSink.CommandInjection, commandInjectionSink, "commandInjectionSink")
}
