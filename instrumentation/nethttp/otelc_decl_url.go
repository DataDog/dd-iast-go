// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package url

import (
	"sync/atomic"
	_ "unsafe"
)

//go:linkname __dd_iast_sources_ready github.com/DataDog/dd-iast-go/internal/taint/sources.hooksReady
var __dd_iast_sources_ready atomic.Bool

//go:linkname __dd_iast_url_woven github.com/DataDog/dd-iast-go/internal/taint/sources.urlWoven
var __dd_iast_url_woven bool

func init() { __dd_iast_url_woven = true }

//go:linkname __dd_iast_enter_source github.com/DataDog/dd-iast-go/internal/taint/sources.EnterSource
func __dd_iast_enter_source(uint8) bool

//go:linkname __dd_iast_set_token github.com/DataDog/dd-iast-go/internal/taint/sources.SetToken
func __dd_iast_set_token(uint8)

//go:linkname __dd_iast_query_value github.com/DataDog/dd-iast-go/internal/taint/sources.QueryValue
//go:noescape
func __dd_iast_query_value(string, string)
