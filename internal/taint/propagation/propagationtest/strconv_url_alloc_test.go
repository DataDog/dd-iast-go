// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

var (
	plainText   = strings.Repeat("value", 8)
	escapedText = strings.Repeat("a%20value+", 4)
	spacedText  = strings.Repeat("a value/", 4)
	quotedText  = `"` + strings.Repeat(`a\tvalue`, 4) + `"`
)

// transformAllocations returns 1 line for each call shape of strconv and of net/url, with the number of heap
// allocations of 1 call.
func transformAllocations() string {
	shapes := []struct {
		name string
		call func() int
	}{
		{"Quote", func() int { return len(strconv.Quote(spacedText)) }},
		{"QuoteToASCII", func() int { return len(strconv.QuoteToASCII(spacedText)) }},
		{"QuoteToGraphic", func() int { return len(strconv.QuoteToGraphic(spacedText)) }},
		{"AppendQuote", func() int {
			var local [128]byte
			return len(strconv.AppendQuote(local[:0], spacedText))
		}},
		{"AppendQuoteToASCII", func() int {
			var local [128]byte
			return len(strconv.AppendQuoteToASCII(local[:8], spacedText))
		}},
		{"AppendQuoteToGraphic that grows", func() int {
			var local [16]byte
			return len(strconv.AppendQuoteToGraphic(local[:0], spacedText))
		}},
		{"Unquote", func() int {
			unquoted, _ := strconv.Unquote(quotedText)
			return len(unquoted)
		}},
		{"Unquote with no escape", func() int {
			unquoted, _ := strconv.Unquote(`"` + plainText[:20] + `"`)
			return len(unquoted)
		}},
		{"QueryUnescape", func() int {
			unescaped, _ := url.QueryUnescape(escapedText)
			return len(unescaped)
		}},
		{"PathUnescape with no escape", func() int {
			unescaped, _ := url.PathUnescape(plainText)
			return len(unescaped)
		}},
		{"QueryEscape", func() int { return len(url.QueryEscape(spacedText)) }},
		{"PathEscape", func() int { return len(url.PathEscape(spacedText)) }},
		{"PathEscape with no escape", func() int { return len(url.PathEscape(plainText)) }},
		{"ParseQuery", func() int {
			values, _ := url.ParseQuery("k=" + escapedText)
			return len(values)
		}},
	}
	var lines strings.Builder
	for _, shape := range shapes {
		allocations := testing.AllocsPerRun(200, func() { allocationSink += shape.call() })
		fmt.Fprintf(&lines, "%s\t%v\n", shape.name, allocations)
	}
	return lines.String()
}

// TestStrconvAndURLAllocateLikeUnwoven compares the heap allocations of strconv and of net/url, with taint
// tracking off, with the numbers of a build with no instrumentation. A hook that makes a value escape adds an
// allocation to each call.
func TestStrconvAndURLAllocateLikeUnwoven(t *testing.T) {
	compareAllocations(t, "strconv-url", transformAllocations, *updateFmtAllocations)
}
