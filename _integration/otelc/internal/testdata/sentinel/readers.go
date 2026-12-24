// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

import (
	"bufio"
	"errors"
	"fmt"
	"net/http"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
)

// fromBody returns an error unless each byte of the value has the body of the request as its source.
func fromBody(r *http.Request, value []byte) error {
	if len(value) == 0 {
		return errors.New("no value")
	}
	end := uint32(0)
	for _, segment := range owner.Attribute(r.Context(), unsafe.Pointer(unsafe.SliceData(value)), uintptr(len(value)), nil) { //nolint:gosec // The value stays live through the call.
		if segment.Range.Off != end || !segment.Known || segment.Source.Origin != constants.OriginHttpRequestBody {
			break
		}
		end += segment.Range.Len
	}
	if int(end) != len(value) {
		return fmt.Errorf("the body is the source of %d bytes of %d", end, len(value))
	}
	return nil
}

// bufioReaderRanges reads a request body through a bufio.Reader that is smaller than the body: a line, a copy
// of buffered bytes, and a line that the reader returns after it moved unread bytes in its buffer.
func bufioReaderRanges() error {
	const first, second = "sentinel-first-line\n", "sentinel-second-line-of-the-body\n"
	request := sentinelRequest{method: http.MethodPost, target: "/", contentType: "text/plain", body: first + second}
	return request.serve(func(r *http.Request) error {
		reader := bufio.NewReaderSize(r.Body, 32)
		line, err := reader.ReadBytes('\n')
		if err != nil || string(line) != first {
			return fmt.Errorf("first line %q: %w", line, err)
		}
		if err := fromBody(r, line); err != nil {
			return fmt.Errorf("first line: %w", err)
		}
		start := make([]byte, 32)
		n, err := reader.Read(start[:8])
		if err != nil || string(start[:n]) != second[:8] {
			return fmt.Errorf("start of the second line %q: %w", start[:n], err)
		}
		if err := fromBody(r, start[:n]); err != nil {
			return fmt.Errorf("start of the second line: %w", err)
		}
		line, err = reader.ReadBytes('\n')
		if err != nil || string(line) != second[8:] {
			return fmt.Errorf("rest of the second line %q: %w", line, err)
		}
		if err := fromBody(r, line); err != nil {
			return fmt.Errorf("rest of the second line: %w", err)
		}
		return nil
	})
}
