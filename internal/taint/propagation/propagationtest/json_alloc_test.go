// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

type allocationRecord struct {
	Name    string   `json:"name"`
	Escaped string   `json:"escaped"`
	Count   int      `json:"count,string"`
	Tags    []string `json:"tags"`
}

var (
	allocationDocument = []byte(`{"name":"request-value","escaped":"a\tbé","count":"7","tags":["a","b"]}`)
	allocationLarge    = []byte(`{"name":"` + strings.Repeat("v", 2000) + `"} {"name":"second"}`)
)

// jsonAllocations returns 1 line for each call shape of encoding/json, with the number of heap allocations of
// 1 call.
func jsonAllocations() string {
	shapes := []struct {
		name string
		call func() int
	}{
		{"Unmarshal into a struct", func() int {
			var value allocationRecord
			_ = json.Unmarshal(allocationDocument, &value)
			return len(value.Name) + value.Count
		}},
		{"Unmarshal into a map", func() int {
			var value map[string]any
			_ = json.Unmarshal(allocationDocument, &value)
			return len(value)
		}},
		{"Unmarshal with no static type", func() int {
			var value any
			_ = json.Unmarshal(allocationDocument, &value)
			return len(allocationDocument)
		}},
		{"Decoder", func() int {
			var value allocationRecord
			_ = json.NewDecoder(bytes.NewReader(allocationDocument)).Decode(&value)
			return len(value.Escaped)
		}},
		{"Decoder that grows its buffer, 2 documents", func() int {
			var first, second allocationRecord
			decoder := json.NewDecoder(bytes.NewReader(allocationLarge))
			_ = decoder.Decode(&first)
			_ = decoder.Decode(&second)
			return len(first.Name) + len(second.Name)
		}},
	}
	var lines strings.Builder
	for _, shape := range shapes {
		allocations := testing.AllocsPerRun(200, func() { allocationSink += shape.call() })
		fmt.Fprintf(&lines, "%s\t%v\n", shape.name, allocations)
	}
	return lines.String()
}
