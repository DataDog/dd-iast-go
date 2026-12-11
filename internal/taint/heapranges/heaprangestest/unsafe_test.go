// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import "unsafe"

func addr[T any](p *T) unsafe.Pointer {
	return unsafe.Pointer(p) //nolint:gosec // Tests pass their own objects to the heap range API.
}
