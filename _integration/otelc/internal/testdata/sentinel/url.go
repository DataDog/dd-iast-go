// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

import (
	"fmt"
	"net/http"
	"net/url"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

// urlUnescapeRanges removes the escapes of the query of a request: the new text keeps the source of the query.
func urlUnescapeRanges() error {
	request := sentinelRequest{method: http.MethodGet, target: "/?sentinel%20escaped+query%2Dvalue"}
	return request.serve(func(r *http.Request) error {
		result, err := url.QueryUnescape(r.URL.RawQuery)
		if err != nil || result != "sentinel escaped query-value" {
			return fmt.Errorf("url.QueryUnescape gave %q, %w", result, err)
		}
		p := unsafe.Pointer(unsafe.StringData(result)) //nolint:gosec // The result remains live during the witness.
		return labelled(r, p, len(result), constants.OriginHttpRequestQuery, "")
	})
}
