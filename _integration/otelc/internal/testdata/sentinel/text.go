// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

import (
	"errors"
	"fmt"
	"net/http"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

// fmtSprintfRanges formats 2 query parameters of a request: each keeps its source in the result, and the text
// between them has none.
func fmtSprintfRanges() error {
	request := sentinelRequest{method: http.MethodGet, target: "/?first=sentinel-first-value&second=sentinel-second-value"}
	return request.serve(func(r *http.Request) error {
		first, second := r.URL.Query().Get("first"), r.URL.Query().Get("second")
		result := fmt.Sprintf("%s and %s", first, second)
		if result != first+" and "+second {
			return fmt.Errorf("fmt.Sprintf gave %q", result)
		}
		p := unsafe.Pointer(unsafe.StringData(result)) //nolint:gosec // The result remains live during the witness.
		if err := labelled(r, p, len(first), constants.OriginHttpRequestParameter, "first"); err != nil {
			return fmt.Errorf("first value: %w", err)
		}
		if err := labelled(r, unsafe.Add(p, len(first)+5), len(second), constants.OriginHttpRequestParameter, "second"); err != nil {
			return fmt.Errorf("second value: %w", err)
		}
		if labelled(r, unsafe.Add(p, len(first)), 5, constants.OriginHttpRequestParameter, "first") == nil {
			return errors.New("the text between the values has a source")
		}
		return nil
	})
}
