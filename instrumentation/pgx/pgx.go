// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package pgx holds the rules that recognize the SQL sanitizers of github.com/jackc/pgx/v5. This module does
// not import pgx: the hooks that the tools add to pgx call into this module.
package pgx

import _ "github.com/DataDog/dd-iast-go/internal/taint/sanitizers" // The hooks call into this package.
