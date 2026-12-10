// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package evidence_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/evidence"
	"github.com/DataDog/dd-iast-go/internal/model"
)

func FuzzSQLRedactionHidesMarkers(f *testing.F) {
	f.Add([]byte{0, 2, 3, 5})
	f.Add([]byte{9, 10, 5, 4})
	f.Add([]byte{7, 8, 12, 13})
	f.Fuzz(func(t *testing.T, input []byte) {
		query := generateQuery(input)
		built, sources, ok := evidence.BuildSQL(evidence.SQL{Query: query.text, Parts: query.parts, Sources: query.sources})
		if !ok {
			t.Fatal("generated query rejected")
		}
		event := model.Event{Sources: sources, Vulnerabilities: []model.Vulnerability{{Evidence: built}}}
		jsonBytes, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		msgBytes, err := event.MarshalMsg(nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range query.markers {
			for i := 0; i+6 <= len(marker); i++ {
				if bytes.Contains(jsonBytes, []byte(marker[i:i+6])) || bytes.Contains(msgBytes, []byte(marker[i:i+6])) {
					t.Fatalf("marker %q leaked for %q", marker, query.text)
				}
			}
		}
		if query.portable {
			for _, keyword := range query.keywords {
				if !bytes.Contains(jsonBytes, []byte(keyword)) || !bytes.Contains(msgBytes, []byte(keyword)) {
					t.Fatalf("portable keyword %q was redacted in %q", keyword, query.text)
				}
			}
		}
	})
}

func FuzzSQLRedactionArbitraryInput(f *testing.F) {
	f.Add([]byte("SELECT 'value'"), 0, 6)
	f.Add([]byte("SELECT \x00"), 0, 3)
	f.Add(bytes.Repeat([]byte("'--/*\"#*/`"), 64<<10/10), 0, 64<<10)
	f.Fuzz(func(t *testing.T, raw []byte, start, end int) {
		if len(raw) > 128 {
			raw = raw[:128]
		}
		query := string(raw)
		if len(query) != 0 && start&1 == 0 {
			start = int(uint(start) % uint(len(query)))
			end = start + 1 + int(uint(end)%uint(len(query)-start))
		}
		result, _, ok := evidence.BuildSQL(evidence.SQL{Query: query, Parts: []evidence.Part{{Start: start, End: end, Source: evidence.Foreign}}})
		if !ok {
			return
		}
		if result == nil {
			t.Fatal("missing evidence")
		}
		pos := 0
		for _, part := range result.ValueParts {
			value := part.Value
			if part.Redacted {
				value = part.Pattern
			}
			if pos+len(value) > len(query) {
				t.Fatalf("piece exceeds query")
			}
			if !part.Redacted && value != query[pos:pos+len(value)] {
				t.Fatalf("piece does not match query")
			}
			pos += len(value)
		}
		if pos != len(query) {
			t.Fatalf("pieces cover %d of %d bytes", pos, len(query))
		}
	})
}
