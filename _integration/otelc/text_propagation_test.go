// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

// textStringer gives its text to fmt through its String method.
type textStringer struct{ text string }

func (s textStringer) String() string { return s.text }

// constantStringer has a tainted field, and a String method that does not use it.
type constantStringer struct{ text string }

func (constantStringer) String() string { return "a-constant-text-that-is-longer-than-32-bytes" }

// textFormatter writes its 2 texts to the state of fmt.
type textFormatter struct{ first, second string }

func (f textFormatter) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, f.first)
	_, _ = state.Write([]byte("+"))
	_, _ = state.Write([]byte(f.second))
}

// TestStandardLibraryTextPropagationInReport checks that a query that a standard library text function builds
// from request data gives a finding with the exact tainted parts and their sources.
func TestStandardLibraryTextPropagationInReport(t *testing.T) {
	if childMode(t) == "" {
		// The evidence shows every range in full: no query of this test has more characters or more parts.
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_TRUNCATION_MAX_VALUE=4096", "DD_IAST_MAX_RANGE_COUNT=100")
		runChild(t, contributorsMode, "DD_IAST_REDACTION_ENABLED=true", "DD_IAST_TRUNCATION_MAX_VALUE=4096", "DD_IAST_MAX_RANGE_COUNT=100")
		return
	}
	if childMode(t) == contributorsMode {
		transformContributorsInReport(t)
		return
	}
	const v, w = reportQueryValue, reportHeaderValue
	fromQuery := func(value string) taintedPart {
		return taintedPart{value: value, origin: constants.OriginHttpRequestParameter, name: "v", source: v}
	}
	fromHeader := func(value string) taintedPart {
		return taintedPart{value: value, origin: constants.OriginHttpRequestHeader, name: "X-W", source: w}
	}
	quoted := strconv.Quote(w)
	ascii := strconv.QuoteToASCII(w)
	var failed problems
	cases := []struct {
		name  string
		build func(v, w string) string
		text  string
		parts []taintedPart
	}{
		{"fmt-string", func(v, _ string) string { return fmt.Sprintf("id=%s;", v) }, "id=" + v + ";", []taintedPart{fromQuery(v)}},
		{"fmt-value", func(_, w string) string { return fmt.Sprintf("%v", w) }, w, []taintedPart{fromHeader(w)}},
		{"fmt-sprint", func(v, w string) string { return fmt.Sprint(v, w, 7) }, v + w + "7", []taintedPart{fromQuery(v), fromHeader(w)}},
		{"fmt-width", func(v, _ string) string { return fmt.Sprintf("%60s|%-60s|", v, v) },
			strings.Repeat(" ", 12) + v + "|" + v + strings.Repeat(" ", 12) + "|", []taintedPart{fromQuery(v), fromQuery(v)}},
		{"fmt-precision", func(v, w string) string { return fmt.Sprintf("%.10s|%.3s", v, w) }, v[:10] + "|hél", []taintedPart{fromQuery(v[:10]), fromHeader("hél")}},
		{"fmt-quoted", func(_, w string) string { return fmt.Sprintf("%q", w) }, quoted, []taintedPart{fromHeader(quoted[1 : len(quoted)-1])}},
		{"fmt-quoted-ascii", func(_, w string) string { return fmt.Sprintf("%+120q", w) },
			strings.Repeat(" ", 120-len(ascii)) + ascii, []taintedPart{fromHeader(ascii[1 : len(ascii)-1])}},
		{"fmt-hexadecimal", func(v, _ string) string { return fmt.Sprintf("%x|% X", v[:20], v[:3]) },
			fmt.Sprintf("%x|% X", v[:20], v[:3]), []taintedPart{fromQuery(fmt.Sprintf("%x", v[:20])), fromQuery("61"), fromQuery("62"), fromQuery("63")}},
		{"fmt-string-method", func(v, _ string) string { return fmt.Sprintf("<%v>", textStringer{text: v}) }, "<" + v + ">", []taintedPart{fromQuery(v)}},
		{"fmt-formatter", func(v, w string) string { return fmt.Sprintf("<%v>", textFormatter{first: v, second: w}) },
			"<" + v + "+" + w + ">", []taintedPart{fromQuery(v), fromHeader(w)}},
		{"fmt-tainted-format", func(v, _ string) string { return fmt.Sprintf(v+" %d %s", 7, "clean") }, v + " 7 clean", []taintedPart{fromQuery(v)}},
		{"fmt-error", func(v, w string) string { return fmt.Errorf("%s: %w", v, fmt.Errorf("cause %s", w)).Error() },
			v + ": cause " + w, []taintedPart{fromQuery(v), fromHeader(w)}},
		{"strings-builder", func(v, w string) string {
			var b strings.Builder
			b.WriteString(v)
			b.WriteByte('-')
			b.Write([]byte(w))
			b.WriteString("-end")
			return b.String()
		}, v + "-" + w + "-end", []taintedPart{fromQuery(v), fromHeader(w)}},
		{"bytes-buffer-clean-overwrite", func(v, w string) string {
			var b bytes.Buffer
			b.WriteString(v)
			b.Write([]byte(v))
			// The clean bytes take the place of the tainted bytes that the buffer drops.
			b.Truncate(8)
			b.WriteString("-a-clean-text-of-24-bytes")
			for range 8 {
				b.WriteByte('.')
			}
			b.WriteString(w)
			return b.String()
		}, v[:8] + "-a-clean-text-of-24-bytes........" + w, []taintedPart{fromQuery(v[:8]), fromHeader(w)}},
		{"bytes-buffer-reset", func(v, w string) string {
			var b bytes.Buffer
			b.WriteString(v)
			b.Reset()
			for range v {
				b.WriteByte('.')
			}
			b.WriteString(w)
			return b.String()
		}, strings.Repeat(".", len(v)) + w, []taintedPart{fromHeader(w)}},
		{"strings-join-tainted-separator", func(v, w string) string { return strings.Join([]string{"first", w, "last"}, v[:4]) },
			"first" + v[:4] + w + v[:4] + "last", []taintedPart{fromQuery(v[:4]), fromHeader(w), fromQuery(v[:4])}},
		{"bytes-join-tainted-separator", func(v, w string) string {
			return string(bytes.Join([][]byte{[]byte("first"), []byte(w), []byte("last")}, []byte(v[:4])))
		}, "first" + v[:4] + w + v[:4] + "last", []taintedPart{fromQuery(v[:4]), fromHeader(w), fromQuery(v[:4])}},
		{"strings-upper-ascii", func(v, _ string) string { return strings.ToUpper("id=" + v) }, "ID=" + strings.ToUpper(v), []taintedPart{fromQuery(strings.ToUpper(v))}},
		{"strings-lower-ascii", func(v, _ string) string { return strings.ToLower(v + ";END") }, strings.ToLower(v) + ";end", []taintedPart{fromQuery(strings.ToLower(v))}},
		{"strings-upper-unicode", func(_, w string) string { return strings.ToUpper("é=" + w) }, "É=" + strings.ToUpper(w), []taintedPart{fromHeader(strings.ToUpper(w))}},
		{"bytes-upper-ascii", func(v, _ string) string { return string(bytes.ToUpper([]byte("id=" + v))) }, "ID=" + strings.ToUpper(v), []taintedPart{fromQuery(strings.ToUpper(v))}},
		{"bytes-lower-unicode", func(v, w string) string { return string(bytes.ToLower([]byte(v[:8] + "É" + strings.ToUpper(w)))) },
			strings.ToLower(v[:8]) + "é" + strings.ToLower(strings.ToUpper(w)), []taintedPart{fromQuery(v[:8]), fromHeader(strings.ToLower(strings.ToUpper(w)))}},
		// The mapping function changes nothing: the result is the value itself.
		{"strings-map-identity", func(v, _ string) string { return strings.Map(func(r rune) rune { return r }, v) }, v, []taintedPart{fromQuery(v)}},
		// Go copies the 25 bytes before the first change. The mapping function made the later bytes: they name no
		// source, and the report does not show them.
		{"strings-map-copied-prefix", func(v, _ string) string {
			return strings.Map(func(r rune) rune {
				if r == 'z' {
					return '!'
				}
				return r
			}, v)
		}, v[:25], []taintedPart{fromQuery(v[:25])}},
		// The result of a replacer names no source, and the report does not show it: the finding comes from the
		// other value.
		{"strings-replacer", func(v, w string) string { return strings.NewReplacer("a", "<a>", "z", "<z>").Replace(v) + "|" + w },
			"|" + w, []taintedPart{fromHeader(w)}},

		{"strconv-quote", func(_, w string) string { return strconv.Quote(w) }, quoted, []taintedPart{fromHeader(quoted[1 : len(quoted)-1])}},
		{"strconv-quote-ascii", func(_, w string) string { return strconv.QuoteToASCII(w) }, ascii, []taintedPart{fromHeader(ascii[1 : len(ascii)-1])}},
		{"strconv-append-quote", func(v, w string) string { return string(strconv.AppendQuote([]byte(v[:4]+"="), w)) },
			v[:4] + "=" + quoted, []taintedPart{fromQuery(v[:4]), fromHeader(quoted[1 : len(quoted)-1])}},
		{"strconv-unquote", func(v, w string) string { return unquoteText(`"` + v[:3] + `\t-\x41-` + w + `"`) },
			v[:3] + "\t-A-" + w, []taintedPart{fromQuery(v[:3]), fromHeader(w)}},
		{"strconv-unquote-no-escape", func(v, w string) string { return unquoteText(`"` + v[:3] + `-clean-` + w + `"`) },
			v[:3] + "-clean-" + w, []taintedPart{fromQuery(v[:3]), fromHeader(w)}},
		// The digits of the escape are the digits 4 and 5 of the header value.
		{"url-query-unescape", func(v, w string) string { return unescapeQuery(v[:4] + "+%" + w[digitsAt+4:digitsAt+6] + "+" + v[4:8]) },
			v[:4] + " E " + v[4:8], []taintedPart{fromQuery(v[:4]), fromHeader("E"), fromQuery(v[4:8])}},
		// The escape has its first digit, 4, in the header value, and its second digit, A, in the query value: the
		// byte that it gives has the first of the 2 sources.
		{"url-escape-of-2-sources", func(v, w string) string { return unescapeQuery("%" + w[digitsAt+4:digitsAt+5] + v[26:27] + v[:3]) },
			"J" + v[:3], []taintedPart{fromHeader("J"), fromQuery(v[:3])}},
		// A text with no escape is the input itself: the clean bytes between the 2 values stay clean.
		{"url-path-unescape-no-escape", func(v, w string) string { return unescapePath(v[:6] + "-clean-" + w) },
			v[:6] + "-clean-" + w, []taintedPart{fromQuery(v[:6]), fromHeader(w)}},
		{"url-wrong-escape", func(v, _ string) string { return "<" + unescapeQuery(v+"%zz") + ">" + v[:2] }, "<>" + v[:2], []taintedPart{fromQuery(v[:2])}},
		{"url-path-escape", func(v, w string) string { return url.PathEscape(v[:3] + " /" + w[:6]) },
			v[:3] + "%20%2Fh%C3%A9llo", []taintedPart{fromQuery(v[:3]), fromHeader("h%C3%A9llo")}},
		{"url-query-escape", func(v, w string) string { return url.QueryEscape(w[:6] + " " + v[:3]) },
			"h%C3%A9llo+" + v[:3], []taintedPart{fromHeader("h%C3%A9llo"), fromQuery(v[:3])}},
	}
	db := sourcesDB(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/case/{name}", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		for _, c := range cases {
			if c.name == r.PathValue("name") {
				runQuery(r.Context(), db, c.build(r.URL.Query().Get("v"), r.Header.Get("X-W")))
				return
			}
		}
		failed.add("%s: unknown case", name)
	})
	a := startAgent(t, true)
	var names []string
	for _, tr := range transports(t, mux) {
		for _, c := range cases {
			name := fmt.Sprintf("%s/%s", tr.name, c.name)
			tr.do(t, request{method: http.MethodGet, target: "/case/" + c.name + "?v=" + v, headers: map[string]string{"X-Case": name, "X-W": w}})
			names = append(names, name)
		}
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	for i, name := range names {
		c := cases[i%len(cases)]
		checkFinding(t, name, spanOf(t, sent, name), constants.VulnerabilityTypeSqlInjection, queryPrefix+c.text+querySuffix, c.parts...)
	}
}

// TestNoFindingOnCleanValues checks that a query with no request data gives no finding. Each case has a control
// in the same handler: the query that has the value of the case with %s gives a finding.
func TestNoFindingOnCleanValues(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_TRUNCATION_MAX_VALUE=4096", "DD_IAST_MAX_RANGE_COUNT=100")
		return
	}
	const (
		v      = reportQueryValue
		number = "12345678901234567"
	)
	db := sourcesDB(t)
	query := func(build func(v, number string) string) func(context.Context, *sql.DB, string, string) {
		return func(ctx context.Context, db *sql.DB, v, number string) { runQuery(ctx, db, build(v, number)) }
	}
	cases := []struct {
		name string
		// clean runs a query that has no request data.
		clean func(ctx context.Context, db *sql.DB, v, number string)
		// value returns the value of the case: the control puts it in a query with %s.
		value func(v, number string) string
	}{
		{"constant", query(func(_, _ string) string { return "a-constant-value-that-is-longer-than-32-bytes" }), nil},
		{"clean-values", query(func(v, _ string) string {
			// A tainted value goes through the pooled buffer of fmt first.
			_ = fmt.Sprintf("%s|%x|%q", v, v, v)
			return fmt.Sprintf("%s-%d-%s-%x-%q", "clean", 7, []byte("bytes"), "hexadecimal", "quoted")
		}), nil},
		{"number-conversion", query(func(_, number string) string {
			parsed, err := strconv.Atoi(number)
			if err != nil {
				return "not-a-number"
			}
			return strconv.Itoa(parsed)
		}), func(_, number string) string { return number }},
		{"bound-argument", func(ctx context.Context, db *sql.DB, v, _ string) {
			if rows, err := db.QueryContext(ctx, "SELECT * FROM t WHERE c = ?", v); err == nil {
				_ = rows.Close()
			}
		}, nil},
		{"constant-string-method", query(func(v, _ string) string {
			return fmt.Sprintf("%s|%v", constantStringer{text: v}, constantStringer{text: v})
		}), nil},
		{"type-verb", query(func(v, _ string) string { return fmt.Sprintf("%T|%T", reportID(v), []byte(v)) }), nil},
		{"pointer-verb", query(func(v, _ string) string { return fmt.Sprintf("%p-padding-to-keep-the-result-on-the-heap", []byte(v)) }), nil},
		{"zero-precision", query(func(v, _ string) string {
			return fmt.Sprintf("%.0s|%.0q|%.0x|padding-to-keep-the-result-on-the-heap", v, v, v)
		}), nil},
		{"byte-slice-values", query(func(v, _ string) string { return fmt.Sprintf("%v|%d", []byte(v), []byte(v)) }), nil},
		{"numbers-after-tainted-text", query(func(v, _ string) string {
			return fmt.Sprintf("%.0s%d|%t|%c|%08.3f|%v", v, len(v), true, 'x', 1.5, []int{1, 2}) + "|padding-to-keep-the-result-on-the-heap"
		}), nil},
	}
	var failed problems
	mux := http.NewServeMux()
	mux.HandleFunc("/case/{name}", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		v, number := r.URL.Query().Get("v"), r.URL.Query().Get("number")
		for _, c := range cases {
			if c.name != r.PathValue("name") {
				continue
			}
			if r.URL.Query().Get("control") == "" {
				c.clean(r.Context(), db, v, number)
				return
			}
			value := v
			if c.value != nil {
				value = c.value(v, number)
			}
			runQuery(r.Context(), db, fmt.Sprintf("%s;", value))
			return
		}
		failed.add("%s: unknown case", name)
	})
	a := startAgent(t, true)
	var names []string
	for _, tr := range transports(t, mux) {
		for _, c := range cases {
			for _, control := range []string{"", "1"} {
				name := fmt.Sprintf("%s/%s/control=%s", tr.name, c.name, control)
				tr.do(t, request{method: http.MethodGet, target: "/case/" + c.name + "?v=" + v + "&number=" + number + "&control=" + control, headers: map[string]string{"X-Case": name}})
				names = append(names, name)
			}
		}
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	for i, name := range names {
		c := cases[i/2%len(cases)]
		span := spanOf(t, sent, name)
		if i%2 == 0 {
			checkNoFinding(t, name, span, constants.VulnerabilityTypeSqlInjection)
			continue
		}
		part := taintedPart{value: v, origin: constants.OriginHttpRequestParameter, name: "v", source: v}
		if c.value != nil {
			part = taintedPart{value: number, origin: constants.OriginHttpRequestParameter, name: "number", source: number}
		}
		checkFinding(t, name, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+part.value+";"+querySuffix, part)
	}
}
