// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package chi holds the rules that taint the route parameters of github.com/go-chi/chi/v5. This module does
// not import chi: the hooks that the tools add to chi call into this module.
package chi

import _ "github.com/DataDog/dd-iast-go/internal/taint/sources" // The hooks call into this package.
