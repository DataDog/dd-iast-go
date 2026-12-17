// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"net/url"
	"strconv"
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// transformRounds calls each hooked function of strconv and of net/url in each round, some of them several
// times, and returns the number of calls of a hooked function.
func transformRounds(rounds int, value string) uint64 {
	var local [128]byte
	for range rounds {
		// Quote, QuoteToASCII and QuoteToGraphic call quoteWith.
		methodCalls += len(strconv.Quote(value)) + len(strconv.QuoteToASCII(value)) + len(strconv.QuoteToGraphic(value))
		methodCalls += len(strconv.AppendQuote(local[:0], value)) + len(strconv.AppendQuoteToASCII(local[:0], value)) + len(strconv.AppendQuoteToGraphic(local[:0], value))
		// Unquote and QuotedPrefix call unquote: with an escape, with no escape, and with a text that is not quoted.
		for _, quoted := range []string{`"` + value + `\n"`, `"` + value + `"`, value} {
			unquoted, _ := strconv.Unquote(quoted)
			prefix, _ := strconv.QuotedPrefix(quoted)
			methodCalls += len(unquoted) + len(prefix)
		}
		// QueryUnescape and PathUnescape call unescape: with an escape, with no escape, and with a wrong escape.
		for _, escaped := range []string{value + "%20", value, value + "%zz"} {
			query, _ := url.QueryUnescape(escaped)
			path, _ := url.PathUnescape(escaped)
			methodCalls += len(query) + len(path)
		}
		// QueryEscape and PathEscape call escape: with a byte to escape, and with none.
		methodCalls += len(url.QueryEscape(value+" ")) + len(url.PathEscape(value))
	}
	return uint64((3 + 3 + 6 + 6 + 2) * rounds) //nolint:gosec // The number of rounds is small.
}

// TestStrconvAndURLTelemetry checks the 2 propagation counts of the telemetry for strconv and net/url: the
// number of hooked functions of the build, and the number of hooked calls in the requests that are analyzed.
func TestStrconvAndURLTelemetry(t *testing.T) {
	if !runChild(t) {
		// Taint tracking is off in this process: the build still has its hooks, and no call is counted.
		mock := mocktracer.Start()
		defer mock.Stop()
		executed := telemetry.ExecutedPropagation.Load()
		transformRounds(5, "value")
		if got := telemetry.ExecutedPropagation.Load() - executed; got != 0 || telemetry.InstrumentedPropagation.Load() != hookedFunctions {
			t.Fatalf("taint tracking off: %d calls counted, %d hooked functions, want %d", got, telemetry.InstrumentedPropagation.Load(), hookedFunctions)
		}
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer finish()
	if knobs.StrconvHookPoints != 5 || knobs.URLHookPoints != 2 {
		t.Fatalf("%d hooked functions of strconv and %d of net/url, want 5 and 2", knobs.StrconvHookPoints, knobs.URLHookPoints)
	}
	if got := telemetry.InstrumentedPropagation.Load(); got != hookedFunctions {
		t.Fatalf("%d hooked functions, want %d", got, hookedFunctions)
	}

	executed := telemetry.ExecutedPropagation.Load()
	done := make(chan uint64)
	go func() { done <- transformRounds(5, f.last) }()
	<-done
	if got := telemetry.ExecutedPropagation.Load() - executed; got != 0 {
		t.Fatalf("a goroutine with no request: %d calls counted", got)
	}
	calls := transformRounds(5, f.last) + transformRounds(3, "clean")
	if got := telemetry.ExecutedPropagation.Load() - executed; got != calls {
		t.Fatalf("in a request: %d calls counted, want %d", got, calls)
	}
}
