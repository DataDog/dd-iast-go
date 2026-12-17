// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package pq

import (
	"sync/atomic"
	_ "unsafe"
)

//go:linkname __dd_iast_sanitizers_ready github.com/DataDog/dd-iast-go/internal/taint/sanitizers.ready
var __dd_iast_sanitizers_ready atomic.Bool

//go:linkname __dd_iast_enter_sanitizer github.com/DataDog/dd-iast-go/internal/taint/sanitizers.Enter
func __dd_iast_enter_sanitizer(uint8) bool

//go:linkname __dd_iast_sql_string github.com/DataDog/dd-iast-go/internal/taint/sanitizers.SQLString
//go:noescape
func __dd_iast_sql_string(string, string)

//go:linkname __dd_iast_sql_buffer github.com/DataDog/dd-iast-go/internal/taint/sanitizers.SQLBuffer
//go:noescape
func __dd_iast_sql_buffer(string, []byte)
