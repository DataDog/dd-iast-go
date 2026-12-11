// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package injection

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/evidence"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
)

func TestRepeatedSourceRedaction(t *testing.T) {
	redaction, name, value := config.RedactionEnabled, config.RedactionNamePattern, config.RedactionValuePattern
	t.Cleanup(func() {
		config.RedactionEnabled, config.RedactionNamePattern, config.RedactionValuePattern = redaction, name, value
	})
	config.RedactionEnabled, config.RedactionNamePattern, config.RedactionValuePattern = true, nil, nil
	const secret = "secret-token"
	source := model.Source{Origin: constants.OriginHttpRequestParameter, Name: "input", Value: secret}
	segments := []owner.Segment{
		{Range: heapranges.Range{Off: 8, Len: 6, Origin: 1}, Source: source, Known: true},
		{Range: heapranges.Range{Off: 16, Len: 5, Origin: 1}, Source: source, Known: true},
	}
	var sources []evidence.Source
	indexes := make(map[heapranges.Origin]int)
	parts, found := partsFromSegments(segments, &sources, indexes, true)
	if !found || len(sources) != 1 || parts[0].Source != parts[1].Source {
		t.Fatalf("parts = %+v, sources = %+v", parts, sources)
	}
	built, outputSources, ok := evidence.BuildSQL(evidence.SQL{Query: "select 'secret' token", Parts: parts, Sources: sources})
	if !ok || len(outputSources) != 1 || !outputSources[0].Redacted {
		t.Fatalf("sources = %+v, ok = %t", outputSources, ok)
	}
	event := model.Event{Sources: outputSources, Vulnerabilities: []model.Vulnerability{{Type: constants.VulnerabilityTypeSqlInjection, Evidence: built}}}
	jsonData, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	msgData, err := event.MarshalMsg(nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(jsonData, []byte(secret)) || bytes.Contains(msgData, []byte(secret)) {
		t.Fatal("masked source value is present in the report")
	}
	var commandSources []evidence.Source
	commandIndexes := make(map[heapranges.Origin]int)
	first, _ := partsFromSegments([]owner.Segment{{Range: heapranges.Range{Len: 6, Origin: 1}, Source: source, Known: true}}, &commandSources, commandIndexes, false)
	second, _ := partsFromSegments([]owner.Segment{{Range: heapranges.Range{Len: 5, Origin: 1}, Source: source, Known: true}}, &commandSources, commandIndexes, false)
	command, commandOutputSources, ok := evidence.BuildCommand(evidence.Command{Words: []evidence.Word{{Text: "secret", Parts: first}, {Text: "token", Parts: second}}, Sources: commandSources})
	if !ok || len(commandOutputSources) != 1 || !commandOutputSources[0].Redacted {
		t.Fatalf("command sources = %+v, ok = %t", commandOutputSources, ok)
	}
	event = model.Event{Sources: commandOutputSources, Vulnerabilities: []model.Vulnerability{{Type: constants.VulnerabilityTypeCommandInjection, Evidence: command}}}
	jsonData, err = json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	msgData, err = event.MarshalMsg(nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(jsonData, []byte(secret)) || bytes.Contains(msgData, []byte(secret)) {
		t.Fatal("masked command source value is present in the report")
	}
	segments[1].Range.Origin |= 1 << 54
	_, _ = partsFromSegments(segments[1:], &sources, indexes, false)
	if len(sources) != 1 || !sources[0].Sensitive {
		t.Fatalf("sensitive source was not shared: %+v", sources)
	}
}
