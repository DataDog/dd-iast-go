// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"bytes"
	"encoding/json"
)

type record struct {
	Name  string `json:"name"`
	Count int    `json:"count,string"`
	Tags  []string
}

//go:noinline
func decodes(raw []byte) int {
	var direct, streamed record
	var local [64]byte
	n := copy(local[:], raw)
	_ = json.Unmarshal(local[:n], &direct)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	_ = decoder.Decode(&streamed)
	return len(direct.Name) + direct.Count + len(streamed.Tags) + len(streamed.Name)
}
