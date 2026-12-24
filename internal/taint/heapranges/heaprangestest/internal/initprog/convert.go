// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

func u32(i int) uint32 {
	if i < 0 || i > 1<<31-1 {
		panic("value out of range")
	}
	return uint32(i)
}

func u64(i int) uint64 {
	if i < 0 {
		panic("value out of range")
	}
	return uint64(i)
}
