// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package http

import (
	"context"
	"sync/atomic"
	_ "unsafe"
)

//go:linkname __dd_iast_sources_ready github.com/DataDog/dd-iast-go/internal/taint/sources.hooksReady
var __dd_iast_sources_ready atomic.Bool

//go:linkname __dd_iast_http_woven github.com/DataDog/dd-iast-go/internal/taint/sources.httpWoven
var __dd_iast_http_woven bool

func init() { __dd_iast_http_woven = true }

//go:linkname __dd_iast_enter_source github.com/DataDog/dd-iast-go/internal/taint/sources.EnterSource
func __dd_iast_enter_source(uint8) bool

//go:linkname __dd_iast_set_token github.com/DataDog/dd-iast-go/internal/taint/sources.SetToken
func __dd_iast_set_token(uint8)

//go:linkname __dd_iast_body_read github.com/DataDog/dd-iast-go/internal/taint/sources.BodyRead
//go:noescape
func __dd_iast_body_read(any, []byte, int)

//go:linkname __dd_iast_request_parameter github.com/DataDog/dd-iast-go/internal/taint/sources.RequestParameter
//go:noescape
func __dd_iast_request_parameter(context.Context, string, string)

//go:linkname __dd_iast_cookie_value github.com/DataDog/dd-iast-go/internal/taint/sources.CookieValue
//go:noescape
func __dd_iast_cookie_value(context.Context, string, string)

//go:linkname __dd_iast_path_parameter github.com/DataDog/dd-iast-go/internal/taint/sources.PathParameter
//go:noescape
func __dd_iast_path_parameter(context.Context, string, string)
