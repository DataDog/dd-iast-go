// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package ddiast is the root package of dd-iast-go. It has no code. An
// application imports it in its tool file to select all the instrumentation
// rules of this module.
//
// The otelc rules use this package as the "path" of the files that they add.
// otelc makes the application import that path, and an application cannot
// import an internal package of this module.
package ddiast
