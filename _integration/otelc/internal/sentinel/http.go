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
	"strings"
	"time"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
)

type sentinelRequest struct {
	http2       bool
	method      string
	target      string
	contentType string
	body        string
	headers     map[string]string
}

// serve sends one request to a server that the dd-trace-go net/http integration traces, and returns the
// result of check, which runs in the handler.
func (request sentinelRequest) serve(check func(*http.Request) error) error {
	mock := mocktracer.Start()
	defer mock.Stop()
	previous := config.RequestSamplingPct
	config.RequestSamplingPct = 100
	defer func() { config.RequestSamplingPct = previous }()
	result := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/users/{id}", func(_ http.ResponseWriter, r *http.Request) { result <- check(r) })
	mux.HandleFunc("/", func(_ http.ResponseWriter, r *http.Request) { result <- check(r) })
	server := httptest.NewUnstartedServer(httptrace.WrapHandler(mux, "sentinel", "sentinel"))
	if request.http2 {
		server.EnableHTTP2 = true
		server.StartTLS()
	} else {
		server.Start()
	}
	defer server.Close()
	sent, err := http.NewRequest(request.method, server.URL+request.target, strings.NewReader(request.body))
	if err != nil {
		return err
	}
	if request.contentType != "" {
		sent.Header.Set("Content-Type", request.contentType)
	}
	for key, value := range request.headers {
		sent.Header.Set(key, value)
	}
	response, err := server.Client().Do(sent)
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

// labelled returns an error unless the whole value has one source of the request, with the given origin and name.
func labelled(r *http.Request, p unsafe.Pointer, n int, origin constants.Origin, name string) error {
	segments := owner.Attribute(r.Context(), p, uintptr(n), nil)
	if len(segments) != 1 || segments[0].Range.Off != 0 || int(segments[0].Range.Len) != n || !segments[0].Known {
		return fmt.Errorf("no single source of the request: %d ranges", len(segments))
	}
	if segments[0].Source.Origin != origin || segments[0].Source.Name != name {
		return fmt.Errorf("source %v %q, want %v %q", segments[0].Source.Origin, segments[0].Source.Name, origin, name)
	}
	return nil
}

func bodyReadLabelled(r *http.Request) error {
	buffer := make([]byte, 64)
	n, _ := io.ReadFull(r.Body, buffer)
	if n == 0 {
		return errors.New("the request has no body")
	}
	return labelled(r, unsafe.Pointer(&buffer[0]), n, constants.OriginHttpRequestBody, "") //nolint:gosec // The buffer stays live through the call.
}

func http2BodyRead() error {
	request := sentinelRequest{http2: true, method: http.MethodPost, target: "/", contentType: "text/plain", body: "sentinel-http2-body"}
	return request.serve(func(r *http.Request) error {
		if r.ProtoMajor != 2 {
			return fmt.Errorf("the request used %s", r.Proto)
		}
		return bodyReadLabelled(r)
	})
}
