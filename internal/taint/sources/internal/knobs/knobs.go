// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package knobs exposes test hooks for the request sources.
package knobs

var (
	// MultipartReady reports whether the hook of mime/multipart is on.
	MultipartReady func() bool
	// RestartMultipart runs the start check of the hook of mime/multipart again. A version that is not empty
	// replaces the Go version of the toolchain.
	RestartMultipart func(version string)
)
