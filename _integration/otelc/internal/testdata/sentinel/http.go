// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

import (
	"database/sql"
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
	"github.com/DataDog/dd-iast-go/internal/spans"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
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

func httpBodyRead() error {
	request := sentinelRequest{method: http.MethodPost, target: "/", contentType: "text/plain", body: "sentinel-http1-body"}
	return request.serve(func(r *http.Request) error {
		if r.ProtoMajor != 1 {
			return fmt.Errorf("the request used %s", r.Proto)
		}
		return bodyReadLabelled(r)
	})
}

func stringLabelled(r *http.Request, value string, origin constants.Origin, name string) error {
	if value == "" {
		return errors.New("no value")
	}
	return labelled(r, unsafe.Pointer(unsafe.StringData(value)), len(value), origin, name) //nolint:gosec // The string stays live through the call.
}

// httpRequestAccessors checks the hook of each accessor of query and form values, cookies and path wildcards.
func httpRequestAccessors() error {
	request := sentinelRequest{
		method: http.MethodPost, target: "/users/sentinel-path?id=sentinel-query&name=sentinel-form",
		contentType: "application/x-www-form-urlencoded", body: "field=sentinel-field",
		headers: map[string]string{"Cookie": "sid=sentinel-sid; all=sentinel-all; named=sentinel-named"},
	}
	return request.serve(func(r *http.Request) error {
		var failures []error
		check := func(accessor, value string, origin constants.Origin, name string) {
			if err := stringLabelled(r, value, origin, name); err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", accessor, err))
			}
		}
		check("url.Values.Get", r.URL.Query().Get("id"), constants.OriginHttpRequestParameter, "id")
		check("Request.FormValue", r.FormValue("name"), constants.OriginHttpRequestParameter, "name")
		check("Request.PostFormValue", r.PostFormValue("field"), constants.OriginHttpRequestParameter, "field")
		if cookie, err := r.Cookie("sid"); err == nil {
			check("Request.Cookie", cookie.Value, constants.OriginHttpRequestCookieValue, "sid")
		} else {
			failures = append(failures, fmt.Errorf("Request.Cookie: %w", err))
		}
		// Cookies gives every cookie its origin: it runs after the accessors that return one cookie.
		for _, cookie := range r.CookiesNamed("named") {
			check("Request.CookiesNamed", cookie.Value, constants.OriginHttpRequestCookieValue, "named")
		}
		for _, cookie := range r.Cookies() {
			if cookie.Name == "all" {
				check("Request.Cookies", cookie.Value, constants.OriginHttpRequestCookieValue, "all")
			}
		}
		check("Request.PathValue", r.PathValue("id"), constants.OriginHttpRequestPathParameter, "id")
		return errors.Join(failures...)
	})
}

// ioReadAllChunks reads a body that io.ReadAll returns in a result of several chunks.
func ioReadAllChunks() error {
	request := sentinelRequest{method: http.MethodPost, target: "/", contentType: "text/plain", body: strings.Repeat("sentinel-chunk-", 200)}
	return request.serve(func(r *http.Request) error {
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) != len(request.body) {
			return fmt.Errorf("read %d bytes: %w", len(body), err)
		}
		return labelled(r, unsafe.Pointer(&body[0]), len(body), constants.OriginHttpRequestBody, "") //nolint:gosec // The body stays live through the call.
	})
}

// httpRequestSQLFinding sends a query parameter of a request to a SQL sink with no other taint call.
func httpRequestSQLFinding() error {
	db, err := sql.Open("iast-init-test", "")
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	request := sentinelRequest{method: http.MethodGet, target: "/?id=sentinel-injected"}
	return request.serve(func(r *http.Request) error {
		_, _ = db.ExecContext(r.Context(), "SELECT * FROM t WHERE c = '"+r.URL.Query().Get("id")+"'") //nolint:gosec // Deliberately exercise SQL injection detection.
		span, ok := tracer.SpanFromContext(r.Context())
		if !ok {
			return errors.New("the request has no span")
		}
		ann := spans.AnnotationFor(span)
		ann.RLock()
		defer ann.RUnlock()
		finding := false
		for _, vulnerability := range ann.Vulnerabilities {
			finding = finding || vulnerability.Type == constants.VulnerabilityTypeSqlInjection
		}
		if !finding {
			return errors.New("no SQL injection finding")
		}
		for _, source := range ann.Sources {
			if source.Origin == constants.OriginHttpRequestParameter && source.Name == "id" {
				return nil
			}
		}
		return fmt.Errorf("the finding does not name the query parameter: %+v", ann.Sources)
	})
}
