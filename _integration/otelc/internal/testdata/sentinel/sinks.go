// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"

	_ "github.com/DataDog/dd-iast-go/_integration/otelc/internal/testdata/initsinks"
	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/spans"
	"github.com/DataDog/dd-iast-go/taint"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)

func sinkReport() error {
	db, err := sql.Open("iast-init-test", "")
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	mock := mocktracer.Start()
	defer mock.Stop()
	previous := config.RequestSamplingPct
	config.RequestSamplingPct = 100
	defer func() { config.RequestSamplingPct = previous }()
	result := errors.New("no sink report")
	wrapped := httptrace.WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		query := strings.Clone("sentinel-query")
		if !taint.TaintString(r.Context(), query, taint.OriginHTTPRequestParameter, "query") {
			return
		}
		sentinelQuery(r.Context(), db, query)
		span, ok := tracer.SpanFromContext(r.Context())
		if !ok {
			return
		}
		ann := spans.AnnotationFor(span)
		ann.RLock()
		defer ann.RUnlock()
		for _, finding := range ann.Vulnerabilities {
			if finding.Type == constants.VulnerabilityTypeSqlInjection {
				result = nil
				return
			}
		}
	}), "sentinel", "sentinel")
	wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://example.test/", nil))
	return result
}

func sentinelQuery(ctx context.Context, db *sql.DB, query string) {
	_, _ = db.ExecContext(ctx, query)
}
