// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package chi

import (
	"context"
	"sync/atomic"
	_ "unsafe"
)

//go:linkname __dd_iast_sources_ready github.com/DataDog/dd-iast-go/internal/taint/sources.hooksReady
var __dd_iast_sources_ready atomic.Bool

//go:linkname __dd_iast_count_path_parameter_hooks github.com/DataDog/dd-iast-go/internal/taint/sources.CountPathParameterHooks
func __dd_iast_count_path_parameter_hooks(uint64)

func init() { __dd_iast_count_path_parameter_hooks(3) }

//go:linkname __dd_iast_enter_source github.com/DataDog/dd-iast-go/internal/taint/sources.EnterSource
func __dd_iast_enter_source(uint8) bool

//go:linkname __dd_iast_set_token github.com/DataDog/dd-iast-go/internal/taint/sources.SetToken
func __dd_iast_set_token(uint8)

//go:linkname __dd_iast_path_parameter github.com/DataDog/dd-iast-go/internal/taint/sources.PathParameter
//go:noescape
func __dd_iast_path_parameter(context.Context, string, string)

//go:linkname __dd_iast_wrapped_path_parameter github.com/DataDog/dd-iast-go/internal/taint/sources.WrappedPathParameter
//go:noescape
func __dd_iast_wrapped_path_parameter(context.Context, string, string)
