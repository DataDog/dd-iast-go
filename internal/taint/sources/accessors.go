// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sources

import (
	"context"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
)

func relabel(ctx context.Context, value string, origin constants.Origin, name string) {
	owner.Relabel(ctx, unsafe.Pointer(unsafe.StringData(value)), uintptr(len(value)), origin, name) //nolint:gosec // The string stays live through the call.
}

// QueryValue gives the parameter origin to a value that url.Values.Get returned for key.
func QueryValue(value, key string) {
	relabel(nil, value, constants.OriginHttpRequestParameter, key) //nolint:staticcheck // net/url has no context: the owner comes from the goroutine.
}

// RequestParameter gives the parameter origin to a value that FormValue or PostFormValue returned for key.
func RequestParameter(ctx context.Context, value, key string) {
	relabel(ctx, value, constants.OriginHttpRequestParameter, key)
}

// CookieValue gives the cookie value origin to the value of the request cookie name.
func CookieValue(ctx context.Context, value, name string) {
	relabel(ctx, value, constants.OriginHttpRequestCookieValue, name)
}

// PathParameter gives the path parameter origin to the value of the path wildcard name.
func PathParameter(ctx context.Context, value, name string) {
	relabel(ctx, value, constants.OriginHttpRequestPathParameter, name)
}

// WrappedPathParameter is PathParameter for a function that got the value from an accessor that also calls
// PathParameter, with no context: 1 call of the function is 1 source execution, not 2.
func WrappedPathParameter(ctx context.Context, value, name string) {
	owner.RelabelWrapper(ctx, unsafe.Pointer(unsafe.StringData(value)), uintptr(len(value)), constants.OriginHttpRequestPathParameter, name) //nolint:gosec // The string stays live through the call.
}
