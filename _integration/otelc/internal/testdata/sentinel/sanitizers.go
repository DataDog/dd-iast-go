// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/lib/pq"
)

// sanitized returns an error unless the memory has a source of the request, and each of its sources has the
// mark of a SQL sanitizer.
func sanitized(r *http.Request, p unsafe.Pointer, n int) error {
	if n == 0 {
		return errors.New("no output")
	}
	known := 0
	for _, segment := range owner.Attribute(r.Context(), p, uintptr(n), nil) {
		if !segment.Known {
			continue
		}
		known++
		if segment.Range.Marks&heapranges.SQLInjectionMark == 0 {
			return fmt.Errorf("the range at %d has no mark", segment.Range.Off)
		}
	}
	if known == 0 {
		return errors.New("the output has no source of the request")
	}
	return nil
}

// sqlSanitizerMarks checks the hook of each SQL sanitizer of lib/pq and pgx: the output of the sanitizer for a
// request value has the mark. EscapeString gets a value with a quote, because it returns a value with no
// quote unchanged, and such a result gets no mark.
func sqlSanitizerMarks() error {
	request := sentinelRequest{
		method: http.MethodGet,
		target: "/?name=sentinel-name-that-is-longer-than-32-bytes&text=sentinel%27text-that-is-longer-than-32-bytes",
	}
	return request.serve(func(r *http.Request) error {
		name, text := r.URL.Query().Get("name"), r.URL.Query().Get("text")
		var failures []error
		check := func(sanitizer, output string) {
			if err := sanitized(r, unsafe.Pointer(unsafe.StringData(output)), len(output)); err != nil { //nolint:gosec // The string stays live through the call.
				failures = append(failures, fmt.Errorf("%s: %w", sanitizer, err))
			}
		}
		check("pq.QuoteIdentifier", pq.QuoteIdentifier(name))
		check("pq.QuoteLiteral", pq.QuoteLiteral(name))
		check("pgx.Identifier.Sanitize", pgx.Identifier{name}.Sanitize())
		var buffer bytes.Buffer
		pq.BufferQuoteIdentifier(name, &buffer)
		if err := sanitized(r, unsafe.Pointer(unsafe.SliceData(buffer.Bytes())), buffer.Len()); err != nil { //nolint:gosec // The buffer stays live through the call.
			failures = append(failures, fmt.Errorf("pq.BufferQuoteIdentifier: %w", err))
		}
		// EscapeString reads only the parameters of the session: the connection needs no server.
		config, err := pgconn.ParseConfig("host=localhost user=sentinel dbname=sentinel sslmode=disable")
		if err != nil {
			return errors.Join(append(failures, err)...)
		}
		client, server := net.Pipe()
		defer func() { _ = client.Close(); _ = server.Close() }()
		conn, err := pgconn.Construct(&pgconn.HijackedConn{
			Conn:              client,
			ParameterStatuses: map[string]string{"standard_conforming_strings": "on", "client_encoding": "UTF8"},
			Config:            config,
		})
		if err != nil {
			return errors.Join(append(failures, err)...)
		}
		escaped, err := conn.EscapeString(text)
		if err != nil {
			failures = append(failures, fmt.Errorf("pgconn.PgConn.EscapeString: %w", err))
		} else {
			check("pgconn.PgConn.EscapeString", escaped)
		}
		return errors.Join(failures...)
	})
}
