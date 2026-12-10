// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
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

func sqlSinkReport() error {
	db, err := sql.Open("iast-init-test", "")
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	return sinkReport(constants.VulnerabilityTypeSqlInjection, func(ctx context.Context, value string) {
		_, _ = db.ExecContext(ctx, value)
	})
}

func commandSinkReport() error {
	return sinkReport(constants.VulnerabilityTypeCommandInjection, func(_ context.Context, value string) {
		// The hook runs before the program is looked up: no program starts.
		_ = exec.Command("/does-not-exist/sentinel", value).Start() //nolint:gosec // The sentinel checks an untrusted command argument.
	})
}

// sinkReport calls a sink with tainted input in a request, and returns an
// error when the sink reports no finding of the given type.
func sinkReport(typ constants.VulnerabilityType, sink func(ctx context.Context, value string)) error {
	mock := mocktracer.Start()
	defer mock.Stop()
	previous := config.RequestSamplingPct
	config.RequestSamplingPct = 100
	defer func() { config.RequestSamplingPct = previous }()
	result := errors.New("the request handler did not run")
	wrapped := httptrace.WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		value := strings.Clone("sentinel-input")
		if !taint.TaintString(r.Context(), value, taint.OriginHTTPRequestParameter, "input") {
			result = errors.New("the input could not be tainted")
			return
		}
		sink(r.Context(), value)
		span, ok := tracer.SpanFromContext(r.Context())
		if !ok {
			result = errors.New("the request has no span")
			return
		}
		ann := spans.AnnotationFor(span)
		ann.RLock()
		defer ann.RUnlock()
		for _, finding := range ann.Vulnerabilities {
			if finding.Type == typ {
				result = nil
				return
			}
		}
		result = fmt.Errorf("the sink reported no %s finding", typ)
	}), "sentinel", "sentinel")
	wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://example.test/", nil))
	return result
}
