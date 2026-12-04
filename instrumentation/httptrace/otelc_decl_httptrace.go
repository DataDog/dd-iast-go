// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package httptrace

import (
	"context"
	"net/http"
	_ "unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)

//go:linkname __dd_iast_enter_owner github.com/DataDog/dd-iast-go/internal/taint/owner.EnterServerWrapper
func __dd_iast_enter_owner(uint8) bool

//go:linkname __dd_iast_before_handle github.com/DataDog/dd-iast-go/internal/taint/owner.WrapBeforeHandle
func __dd_iast_before_handle(*ServeConfig, http.ResponseWriter, *http.Request) (http.ResponseWriter, *http.Request, func(), bool)

//go:linkname __dd_iast_start_request_span github.com/DataDog/dd-iast-go/internal/taint/owner.WrapStartRequestSpan
func __dd_iast_start_request_span(*http.Request, ...tracer.StartSpanOption) (*tracer.Span, context.Context, FinishSpanFunc)
