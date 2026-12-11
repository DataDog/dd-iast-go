// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

func TestFindingTransportToAgent(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false")
		return
	}
	db := sourcesDB(t)
	handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		tagCase(r, r.Header.Get("X-Case"))
		runQuery(r.Context(), db, r.URL.Query().Get("id"))
	})
	// The evidence and the sources that each transport sent, for each place where the tracer puts the event.
	sent := map[string][]string{}
	for _, metaStructs := range []bool{true, false} {
		a := startAgent(t, metaStructs)
		var names []string
		for _, tr := range transports(t, handler) {
			tr.do(t, request{target: "/?id=transport-value-" + tr.name, headers: map[string]string{"X-Case": tr.name}})
			names = append(names, tr.name)
		}
		finished := a.finishedSpans(t)
		for _, name := range names {
			span := spanOf(t, finished, name)
			if span.parent != 0 {
				t.Errorf("%s: the server span is not the root span of its trace", name)
			}
			// The keys are written here, not taken from the code that sends them: the agent knows these names.
			_, inMetaStruct := span.metaStruct["iast"]
			_, inJSON := span.meta["_dd.iast.json"]
			if inMetaStruct != metaStructs || inJSON == metaStructs {
				t.Errorf("%s: span_meta_structs %t: event in meta_struct %t, in the JSON tag %t", name, metaStructs, inMetaStruct, inJSON)
			}
			if enabled, priority := span.metrics["_dd.iast.enabled"], span.metrics["_sampling_priority_v1"]; enabled != 1 || priority != 2 {
				t.Errorf("%s: span_meta_structs %t: _dd.iast.enabled is %v and the sampling priority is %v, want 1 and 2", name, metaStructs, enabled, priority)
			}
			value := "transport-value-" + name
			checkFinding(t, name, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+value+querySuffix,
				taintedPart{value: value, origin: constants.OriginHttpRequestParameter, name: "id", source: value})
			event, _ := span.event(t)
			for i := range event.Vulnerabilities {
				// The identifiers of the span and of the stack trace are different in each request.
				event.Vulnerabilities[i].Location.SpanID, event.Vulnerabilities[i].Location.StackID = 0, ""
			}
			content, err := json.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			sent[name] = append(sent[name], string(content))
		}
	}
	for name, events := range sent {
		if len(events) != 2 || events[0] != events[1] {
			t.Errorf("%s: the event in meta_struct and the event in the JSON tag differ: %s", name, events)
		}
	}
}
