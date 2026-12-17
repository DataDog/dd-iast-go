// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import "testing"

// TestStrconvDrift fails when a function that the strconv wrappers hook, or one whose behavior they rely on,
// changes. The wrappers find the output bytes of each input character from how these functions write them.
func TestStrconvDrift(t *testing.T) {
	checkDrift(t, "strconv", func(goroot string) string {
		return functionHashes(t, goroot, "strconv",
			"quoteWith", "unquote", "AppendQuote", "AppendQuoteToASCII", "AppendQuoteToGraphic",
			"appendQuotedWith", "appendEscapedRune", "UnquoteChar")
	})
}

// TestURLDrift fails when a function that the net/url wrappers hook changes.
func TestURLDrift(t *testing.T) {
	checkDrift(t, "url", func(goroot string) string {
		return functionHashes(t, goroot, "net/url", "unescape", "escape")
	})
}
