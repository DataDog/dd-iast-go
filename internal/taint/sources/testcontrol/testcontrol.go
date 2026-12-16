// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package testcontrol gives tests outside the sources package the controls of the request source hooks that
// they need. It is for tests only: production code must not import it.
package testcontrol

import (
	_ "github.com/DataDog/dd-iast-go/internal/taint/sources" // Sets the knobs.
	"github.com/DataDog/dd-iast-go/internal/taint/sources/internal/knobs"
)

// MultipartReady reports whether the hook of mime/multipart is on.
func MultipartReady() bool { return knobs.MultipartReady() }

// RestartMultipart runs the start check of the hook of mime/multipart again. A version that is not empty
// replaces the Go version of the toolchain: an unsupported one turns the hook off.
func RestartMultipart(version string) { knobs.RestartMultipart(version) }
