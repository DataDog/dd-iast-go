// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	chitrace "github.com/DataDog/dd-trace-go/contrib/go-chi/chi.v5/v2"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/go-chi/chi/v5"
)

// chiRouteParameters checks the hook of each accessor of chi route parameters, in a router that only the
// dd-trace-go chi middleware traces.
func chiRouteParameters() error {
	mock := mocktracer.Start()
	defer mock.Stop()
	previous := config.RequestSamplingPct
	config.RequestSamplingPct = 100
	defer func() { config.RequestSamplingPct = previous }()
	result := make(chan error, 1)
	router := chi.NewRouter()
	router.Use(chitrace.Middleware())
	router.Get("/{function}/{context}/{method}", func(_ http.ResponseWriter, r *http.Request) {
		var failures []error
		check := func(accessor, value, name string) {
			if err := stringLabelled(r, value, constants.OriginHttpRequestPathParameter, name); err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", accessor, err))
			}
		}
		// The 2 functions call the method. In a new goroutine, which has no request owner, the hook of the
		// method does nothing: only the hooks of the functions, which have the request context, can work.
		values := make(chan [2]string, 1)
		go func() { values <- [2]string{chi.URLParam(r, "function"), chi.URLParamFromCtx(r.Context(), "context")} }()
		fromFunctions := <-values
		check("chi.URLParam", fromFunctions[0], "function")
		check("chi.URLParamFromCtx", fromFunctions[1], "context")
		check("chi.Context.URLParam", chi.RouteContext(r.Context()).URLParam("method"), "method")
		result <- errors.Join(failures...)
	})
	server := httptest.NewServer(router)
	defer server.Close()
	response, err := server.Client().Get(server.URL + "/sentinel-function/sentinel-context/sentinel-method")
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	select {
	case err := <-result:
		return err
	case <-time.After(10 * time.Second):
		return errors.New("the handler did not run")
	}
}
