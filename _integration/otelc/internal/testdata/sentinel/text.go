// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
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

// joinedRanges checks a text that has the 2 query parameters of the request with " and " between them: each
// value keeps its source, and the text between them has none.
func joinedRanges(r *http.Request, p unsafe.Pointer, first, second string) error {
	if err := labelled(r, p, len(first), constants.OriginHttpRequestParameter, "first"); err != nil {
		return fmt.Errorf("first value: %w", err)
	}
	if err := labelled(r, unsafe.Add(p, len(first)+5), len(second), constants.OriginHttpRequestParameter, "second"); err != nil {
		return fmt.Errorf("second value: %w", err)
	}
	if len(owner.Attribute(r.Context(), unsafe.Add(p, len(first)), 5, nil)) != 0 {
		return errors.New("the text between the values has a source")
	}
	return nil
}

// stringsBuilderRanges writes 2 query parameters of a request to a strings.Builder, as a string and as bytes.
func stringsBuilderRanges() error {
	request := sentinelRequest{method: http.MethodGet, target: "/?first=sentinel-first-value&second=sentinel-second-value"}
	return request.serve(func(r *http.Request) error {
		first, second := r.URL.Query().Get("first"), r.URL.Query().Get("second")
		var b strings.Builder
		b.WriteString(first)
		b.WriteString(" and ")
		b.Write([]byte(second))
		result := b.String()
		if result != first+" and "+second {
			return fmt.Errorf("the strings.Builder has %q", result)
		}
		return joinedRanges(r, unsafe.Pointer(unsafe.StringData(result)), first, second) //nolint:gosec // The result remains live during the witness.
	})
}

// bytesBufferRanges writes 2 query parameters of a request to a bytes.Buffer, as bytes and as a string, after
// the buffer dropped a tainted content.
func bytesBufferRanges() error {
	request := sentinelRequest{method: http.MethodGet, target: "/?first=sentinel-first-value&second=sentinel-second-value"}
	return request.serve(func(r *http.Request) error {
		first, second := r.URL.Query().Get("first"), r.URL.Query().Get("second")
		var b bytes.Buffer
		b.WriteString(second)
		b.WriteString(second)
		b.Reset()
		b.Write([]byte(first))
		for range 5 {
			b.WriteByte(' ')
		}
		b.WriteString(second)
		result := b.Bytes()
		if string(result) != first+"     "+second {
			return fmt.Errorf("the bytes.Buffer has %q", result)
		}
		return joinedRanges(r, unsafe.Pointer(unsafe.SliceData(result)), first, second) //nolint:gosec // The result remains live during the witness.
	})
}
