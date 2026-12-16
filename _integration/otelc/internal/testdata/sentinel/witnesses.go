// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

// witnesses maps the name of each hook of the manifest to a function that
// uses the hook and returns an error when the hook does not work.
var witnesses = map[string]func() error{
	"heap_concat_copy":    heapConcatCopy,
	"heap_set_any_clear":  heapSetAnyClear,
	"heap_sweep_reuse":    heapSweepReuse,
	"sql_sink_report":     sqlSinkReport,
	"command_sink_report": commandSinkReport,
	// The HTTP/2 body receiver is in net/http until go1.26, then in net/http/internal/http2.
	"http2_body_read_bundled":  http2BodyRead,
	"http2_body_read_internal": http2BodyRead,
	"http_body_read":           httpBodyRead,
	"http_request_accessors":   httpRequestAccessors,
	"io_readall_chunks":        ioReadAllChunks,
	"http_request_sql_finding": httpRequestSQLFinding,
	"chi_route_parameters":     chiRouteParameters,
	"fmt_sprintf_ranges":       fmtSprintfRanges,
	"strings_builder_ranges":   stringsBuilderRanges,
	"bytes_buffer_ranges":      bytesBufferRanges,
	"url_unescape_ranges":      urlUnescapeRanges,
	"sql_sanitizer_marks":      sqlSanitizerMarks,
	"bufio_reader_ranges":      bufioReaderRanges,
	"json_decode_ranges":       jsonDecodeRanges,
	"json_refill_ranges":       jsonRefillRanges,
	"jsonv2_decode_ranges":     jsonV2DecodeRanges,
	"multipart_form_fields":    multipartFormFields,
}
