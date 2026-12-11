// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package taint

import (
	"context"
	"runtime"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
)

// Origin identifies the kind of an untrusted value.
type Origin string

const (
	OriginHTTPRequestParameter          Origin = "http.request.parameter"
	OriginHTTPRequestHeader             Origin = "http.request.header"
	OriginHTTPRequestPath               Origin = "http.request.path"
	OriginHTTPRequestBody               Origin = "http.request.body"
	OriginHTTPRequestQuery              Origin = "http.request.query"
	OriginHTTPRequestPathParameter      Origin = "http.request.path.parameter"
	OriginHTTPRequestCookieValue        Origin = "http.request.cookie.value"
	OriginHTTPRequestURI                Origin = "http.request.uri"
	OriginHTTPRequestMultipartParameter Origin = "http.request.multipart.parameter"
)

var origins = map[Origin]constants.Origin{
	OriginHTTPRequestParameter:          constants.OriginHttpRequestParameter,
	OriginHTTPRequestHeader:             constants.OriginHttpRequestHeader,
	OriginHTTPRequestPath:               constants.OriginHttpRequestPath,
	OriginHTTPRequestBody:               constants.OriginHttpRequestBody,
	OriginHTTPRequestQuery:              constants.OriginHttpRequestQuery,
	OriginHTTPRequestPathParameter:      constants.OriginHttpRequestPathParameter,
	OriginHTTPRequestCookieValue:        constants.OriginHttpRequestCookieValue,
	OriginHTTPRequestURI:                constants.OriginHttpRequestUri,
	OriginHTTPRequestMultipartParameter: constants.OriginHttpRequestMultipartParameter,
}

// TaintString labels a string for the current request.
func TaintString(ctx context.Context, s string, origin Origin, name string) bool {
	kind, ok := origins[origin]
	if !ok {
		return false
	}
	result := owner.AddSource(ctx, unsafe.Pointer(unsafe.StringData(s)), uintptr(len(s)), heapranges.Immutable, kind, name, s) //nolint:gosec // KeepAlive preserves the source during the call.
	runtime.KeepAlive(s)
	return result
}

// TaintBytes labels a byte slice for the current request.
func TaintBytes(ctx context.Context, b []byte, origin Origin, name string) bool {
	if !heapranges.Enabled() {
		return false
	}
	kind, ok := origins[origin]
	if !ok {
		return false
	}
	// A slice that gets no label is still counted as a source execution, but its bytes are not copied.
	var value string
	if len(b) >= 2 && len(b) <= 64<<10 {
		value = string(b)
	}
	result := owner.AddSource(ctx, unsafe.Pointer(unsafe.SliceData(b)), uintptr(len(b)), heapranges.Exposed, kind, name, value) //nolint:gosec // KeepAlive preserves the source during the call.
	runtime.KeepAlive(b)
	return result
}

// IsTaintedString reports whether a string has a label of the current request.
func IsTaintedString(ctx context.Context, s string) bool {
	result := owner.IsTainted(ctx, unsafe.Pointer(unsafe.StringData(s)), uintptr(len(s))) //nolint:gosec // KeepAlive preserves the source during the call.
	runtime.KeepAlive(s)
	return result
}

// IsTaintedBytes reports whether a byte slice has a label of the current request.
func IsTaintedBytes(ctx context.Context, b []byte) bool {
	result := owner.IsTainted(ctx, unsafe.Pointer(unsafe.SliceData(b)), uintptr(len(b))) //nolint:gosec // KeepAlive preserves the source during the call.
	runtime.KeepAlive(b)
	return result
}
