// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/spans"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
	"github.com/tinylib/msgp/msgp"
)

// caseTag is the span tag that a test handler sets, so that the test finds the span of each request.
const caseTag = "test.case"

type agent struct {
	mu sync.Mutex
	// +checklocks:mu
	payloads [][]byte
	server   *httptest.Server
}

// startAgent starts a real tracer that sends its traces to a new agent. metaStructs is the value of the
// span_meta_structs field that the agent announces.
func startAgent(t *testing.T, metaStructs bool) *agent {
	t.Helper()
	a := &agent{}
	a.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/info":
			_ = json.NewEncoder(w).Encode(map[string]any{"endpoints": []string{"/v0.4/traces"}, "span_meta_structs": metaStructs})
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
	}))
	t.Cleanup(a.server.Close)
	if err := tracer.Start(tracer.WithAgentURL(a.server.URL)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tracer.Stop)
	return a
}

type sentSpan struct {
	raw        []byte
	name       string
	id, parent uint64
	meta       map[string]string
	metrics    map[string]float64
	metaStruct map[string][]byte
}

// finishedSpans stops the tracer, which sends every finished span, and returns the spans that the agent received.
func (a *agent) finishedSpans(t *testing.T) []sentSpan {
	t.Helper()
	tracer.Stop()
	a.mu.Lock()
	defer a.mu.Unlock()
	var result []sentSpan
	for _, payload := range a.payloads {
		traces, rest, err := msgp.ReadArrayHeaderBytes(payload)
		if err != nil {
			t.Fatalf("agent payload: %v", err)
		}
		for range traces {
			var count uint32
			if count, rest, err = msgp.ReadArrayHeaderBytes(rest); err != nil {
				t.Fatalf("agent payload: %v", err)
			}
			for range count {
				after, err := msgp.Skip(rest)
				if err != nil {
					t.Fatalf("agent payload: %v", err)
				}
				raw := rest[:len(rest)-len(after)]
				rest = after
				value, _, err := msgp.ReadIntfBytes(raw)
				if err != nil {
					t.Fatalf("agent payload: %v", err)
				}
				fields, ok := value.(map[string]any)
				if !ok {
					t.Fatalf("agent payload: a span is %T", value)
				}
				span := sentSpan{raw: raw, id: unsigned(fields["span_id"]), parent: unsigned(fields["parent_id"]),
					meta: map[string]string{}, metrics: map[string]float64{}, metaStruct: map[string][]byte{}}
				span.name, _ = fields["name"].(string)
				if meta, ok := fields["meta"].(map[string]any); ok {
					for key, value := range meta {
						span.meta[key], _ = value.(string)
					}
				}
				if metrics, ok := fields["metrics"].(map[string]any); ok {
					for key, value := range metrics {
						span.metrics[key] = number(value)
					}
				}
				if metaStruct, ok := fields["meta_struct"].(map[string]any); ok {
					for key, value := range metaStruct {
						span.metaStruct[key], _ = value.([]byte)
					}
				}
				result = append(result, span)
			}
		}
	}
	return result
}

func unsigned(value any) uint64 {
	switch v := value.(type) {
	case uint64:
		return v
	case int64:
		return uint64(v) //nolint:gosec // The value is a span identifier.
	default:
		return 0
	}
}

func number(value any) float64 {
	switch v := value.(type) {
	case float64:
		return v
	case float32:
		return float64(v)
	case int64:
		return float64(v)
	case uint64:
		return float64(v)
	default:
		return 0
	}
}

// event returns the IAST event of the span, from the place where the tracer put it. It returns false when the
// span has no event.
func (s sentSpan) event(t *testing.T) (model.Event, bool) {
	t.Helper()
	var event model.Event
	if data, ok := s.metaStruct[spans.SpanTagMetaStruct]; ok {
		if _, err := event.UnmarshalMsg(data); err != nil {
			t.Fatalf("meta_struct event: %v", err)
		}
		return event, true
	}
	if data, ok := s.meta[spans.SpanTagJson]; ok {
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			t.Fatalf("JSON event: %v", err)
		}
		return event, true
	}
	return event, false
}

func spanOf(t *testing.T, all []sentSpan, name string) sentSpan {
	t.Helper()
	var found []sentSpan
	for _, span := range all {
		if span.meta[caseTag] == name {
			found = append(found, span)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: %d spans, want 1", name, len(found))
	}
	return found[0]
}
