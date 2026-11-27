// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import "testing"

func TestReservedEntryValues(t *testing.T) {
	testReuse(t, "reserved", "2", map[string]string{
		"private": "private", "poison": "poison", "ordinary span": "ordinary",
		"sensitive span": "sensitive", "unknown span": "unknown",
	})
}
