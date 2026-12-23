// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Command outside is an application in a module that is not below
// github.com/DataDog/dd-iast-go, as the application of a user is. It imports no
// package of dd-iast-go: Go permits no import of an internal package from this
// module, and the instrumentation tool must not add one.
//
// The program sends 1 request to a handler that uses a weak hash and runs a
// SQL query that contains a request parameter. It reads the findings from the
// traces that a local agent receives. It exits with 0 only when the findings
// are the expected ones: a weak hash finding, and a SQL injection finding if
// and only if DD_IAST_TAINT_TRACKING_ENABLED is true.
//
// Run it with DD_IAST_REQUEST_SAMPLING=100: by default, only a part of the
// requests is analyzed, and the program sends only 1 request.
package main

import (
	"context"
	"crypto/md5" //nolint:gosec // Deliberately exercise weak hash detection.
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"sync"
	"time"

	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
	"github.com/tinylib/msgp/msgp"
)

const (
	// findingsTag is the span tag that holds the findings as JSON, when the
	// agent does not support span_meta_structs.
	findingsTag  = "_dd.iast.json"
	weakHash     = "WEAK_HASH"
	sqlInjection = "SQL_INJECTION"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
	fmt.Println("PASS")
}

func run() error {
	// An unset or invalid value means false, as in dd-iast-go.
	taintTracking, _ := strconv.ParseBool(os.Getenv("DD_IAST_TAINT_TRACKING_ENABLED"))

	agent := &agent{}
	agentServer := httptest.NewServer(agent)
	defer agentServer.Close()
	if err := tracer.Start(tracer.WithAgentURL(agentServer.URL), tracer.WithLogStartup(false)); err != nil {
		return fmt.Errorf("start the tracer: %w", err)
	}
	defer tracer.Stop()

	db := sql.OpenDB(noopConnector{})
	defer func() { _ = db.Close() }()
	app := httptest.NewServer(httptrace.WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		digest := md5.Sum([]byte("value")) //nolint:gosec // Deliberately exercise weak hash detection.
		//nolint:gosec // Deliberately exercise SQL injection detection.
		if _, err := db.ExecContext(r.Context(), "SELECT "+r.URL.Query().Get("q")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprintf(w, "%x", digest)
	}), "outside", "/"))
	defer app.Close()

	client := &http.Client{Timeout: 30 * time.Second}
	response, err := client.Get(app.URL + "/?q=" + url.QueryEscape("1 OR 1=1"))
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("request: status %d", response.StatusCode)
	}

	// Stop sends every finished span to the agent.
	tracer.Stop()
	found, err := agent.findingTypes()
	if err != nil {
		return err
	}
	fmt.Printf("taint tracking: %t, findings: %v\n", taintTracking, found)
	var problems []error
	if !found[weakHash] {
		problems = append(problems, errors.New("no "+weakHash+" finding: is the application built with otelc or Orchestrion, and is DD_IAST_REQUEST_SAMPLING 100?"))
	}
	if taintTracking && !found[sqlInjection] {
		problems = append(problems, errors.New("no "+sqlInjection+" finding with taint tracking on"))
	}
	if !taintTracking && found[sqlInjection] {
		problems = append(problems, errors.New("a "+sqlInjection+" finding with taint tracking off"))
	}
	return errors.Join(problems...)
}

// agent is a trace agent that keeps the trace payloads that it receives.
type agent struct {
	mu       sync.Mutex
	payloads [][]byte
}

func (a *agent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/info":
		_ = json.NewEncoder(w).Encode(map[string]any{"endpoints": []string{"/v0.4/traces"}, "span_meta_structs": false})
	case "/v0.4/traces":
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		a.mu.Lock()
		a.payloads = append(a.payloads, body)
		a.mu.Unlock()
		_, _ = w.Write([]byte(`{"rate_by_service":{}}`))
	default:
		_, _ = w.Write([]byte(`{}`))
	}
}

// findingTypes returns the types of the findings in the spans that the agent
// received.
func (a *agent) findingTypes() (map[string]bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	found := map[string]bool{}
	for _, payload := range a.payloads {
		// A payload is an array of traces, and a trace is an array of spans.
		value, _, err := msgp.ReadIntfBytes(payload)
		if err != nil {
			return nil, fmt.Errorf("agent payload: %w", err)
		}
		traces, _ := value.([]any)
		for _, trace := range traces {
			spans, _ := trace.([]any)
			for _, span := range spans {
				fields, _ := span.(map[string]any)
				meta, _ := fields["meta"].(map[string]any)
				data, ok := meta[findingsTag].(string)
				if !ok {
					continue
				}
				var event struct {
					Vulnerabilities []struct {
						Type string `json:"type"`
					} `json:"vulnerabilities"`
				}
				if err := json.Unmarshal([]byte(data), &event); err != nil {
					return nil, fmt.Errorf("%s: %w", findingsTag, err)
				}
				for _, vulnerability := range event.Vulnerabilities {
					found[vulnerability.Type] = true
				}
			}
		}
	}
	return found, nil
}

// noopConnector gives connections that accept every query and do nothing.
type noopConnector struct{}

func (noopConnector) Connect(context.Context) (driver.Conn, error) { return noopConn{}, nil }
func (noopConnector) Driver() driver.Driver                        { return noopDriver{} }

type noopDriver struct{}

func (noopDriver) Open(string) (driver.Conn, error) { return noopConn{}, nil }

type noopConn struct{}

func (noopConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (noopConn) Close() error                        { return nil }
func (noopConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }
func (noopConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}
