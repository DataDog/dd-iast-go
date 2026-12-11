// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build !goexperiment.jsonv2

package otelc_test

// jsonV2 follows the build constraint that package encoding/json uses to select its implementation.
const jsonV2 = false
