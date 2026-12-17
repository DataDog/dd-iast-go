// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package stdlib holds the rules that keep taint ranges through standard library functions that copy bytes with
// no runtime hook.
package stdlib

import _ "github.com/DataDog/dd-iast-go/internal/taint/propagation" // The hooks call into this package.
