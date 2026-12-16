// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

// contributorsMode is the mode of the child process that checks the bytes that 2 values made together.
const contributorsMode = "contributors"

// digitsAt is the offset of the digits "0123456789" in the header value of the report tests.
var digitsAt = strings.Index(reportHeaderValue, "0123456789")

// unquoteText, unescapeQuery and unescapePath return "" for a text that the function does not accept.

func unquoteText(quoted string) string {
	text, err := strconv.Unquote(quoted)
	if err != nil {
		return ""
	}
	return text
}

func unescapeQuery(escaped string) string {
	text, err := url.QueryUnescape(escaped)
	if err != nil {
		return ""
	}
	return text
}

func unescapePath(escaped string) string {
	text, err := url.PathUnescape(escaped)
	if err != nil {
		return ""
	}
	return text
}

// runCondition runs a query that has the value in the place of a column name. With redaction on, the report
// hides each literal of a query, and it shows a name.
func runCondition(r *http.Request, db *sql.DB, value string) {
	rows, err := db.QueryContext(r.Context(), conditionPrefix+value+conditionSuffix) //nolint:gosec // Deliberately exercise SQL injection detection.
	if err == nil {
		_ = rows.Close()
	}
}

const (
	conditionPrefix = "SELECT * FROM t WHERE "
	conditionSuffix = " IS NOT NULL"
)

// transformContributorsInReport checks the report of a byte that a transform made from the bytes of 2 values,
// when one value is sensitive, and when one value is from another request.
func transformContributorsInReport(t *testing.T) {
	t.Helper()
	var (
		failed problems
		mu     sync.Mutex
		// kept is a value of a request that is not the request that uses it.
		kept string
	)
	stored, release := make(chan struct{}), make(chan struct{})
	db := sourcesDB(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/case/{name}", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		// The value is "column%4": the escape of the last byte of the name has no second digit.
		v := r.URL.Query().Get("v")
		switch r.PathValue("name") {
		case "keep":
			mu.Lock()
			kept = r.Header.Get("X-Tail")
			mu.Unlock()
			// The request stays open while the other request uses its value.
			stored <- struct{}{}
			<-release
		case "sensitive":
			// The second digit of the escape is the first byte of a header that the redaction rules name.
			runCondition(r, db, unescapeQuery(v+r.Header.Get("Authorization")))
		case "two-requests":
			mu.Lock()
			old := kept
			mu.Unlock()
			runCondition(r, db, unescapeQuery(v+old))
		case "control":
			runCondition(r, db, unescapeQuery(v+r.Header.Get("X-Tail")))
		default:
			failed.add("%s: unknown case", name)
		}
	})
	a := startAgent(t, true)
	var names []string
	for _, tr := range transports(t, mux) {
		send := func(c string) request {
			name := fmt.Sprintf("%s/%s", tr.name, c)
			names = append(names, name)
			return request{method: http.MethodGet, target: "/case/" + c + "?v=column%254",
				headers: map[string]string{"X-Case": name, "X-Tail": "1_tail", "Authorization": "1_key"}}
		}
		tr.do(t, send("sensitive"))
		tr.do(t, send("control"))
		keep, done := send("keep"), make(chan error, 1)
		go func() {
			_, err := tr.send(keep)
			done <- err
		}()
		<-stored
		tr.do(t, send("two-requests"))
		release <- struct{}{}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	// part describes a part of the evidence: its text, or the size of its mask, and the origin of the source that
	// it names ("" for no source). The report hides the name of a sensitive source.
	type part struct {
		value  string
		hidden int
		source constants.Origin
	}
	const parameter, header = constants.OriginHttpRequestParameter, constants.OriginHttpRequestHeader
	for _, name := range names {
		span := spanOf(t, sent, name)
		var want []part
		switch c := name[strings.Index(name, "/")+1:]; c {
		case "keep":
			checkNoFinding(t, name, span, constants.VulnerabilityTypeSqlInjection)
			continue
		case "control":
			// The byte that the escape gives has the first of its 2 sources, and the report shows it.
			want = []part{{value: conditionPrefix}, {value: "columnA", source: parameter}, {value: "_tail", source: header}, {value: conditionSuffix}}
		case "sensitive":
			// The byte that the escape gives names the query parameter. It is sensitive, and the report then hides
			// each byte of its source.
			want = []part{{value: conditionPrefix}, {hidden: 7, source: parameter}, {hidden: 4, source: header}, {value: conditionSuffix}}
		case "two-requests":
			// The byte that the escape gives, and the bytes of the other request, name no source: the report hides
			// them.
			want = []part{{value: conditionPrefix}, {value: "column", source: parameter}, {hidden: 6}, {value: conditionSuffix}}
		}
		event, _ := span.event(t)
		findings := findingsOf(event, constants.VulnerabilityTypeSqlInjection)
		if len(findings) != 1 || findings[0].Evidence == nil {
			t.Errorf("%s: %d findings, want 1: %+v", name, len(findings), event)
			continue
		}
		var got []part
		for _, valuePart := range findings[0].Evidence.ValueParts {
			described := part{value: valuePart.Value}
			if valuePart.Redacted {
				described.hidden = len(valuePart.Pattern)
			}
			if index := valuePart.SourceIndex; index != nil && *index >= 0 && *index < len(event.Sources) {
				described.source = event.Sources[*index].Origin
			}
			// Parts with the same description that follow each other are 1 part of the text.
			if last := len(got) - 1; last >= 0 && got[last].source == described.source && (got[last].hidden != 0) == (described.hidden != 0) {
				got[last].value += described.value
				got[last].hidden += described.hidden
				continue
			}
			got = append(got, described)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: evidence parts %+v, want %+v", name, got, want)
		}
	}
}

// TestSameValueFromTwoSources checks that a value that a request has 2 times, as a path parameter and as a
// query parameter, names the source that the handler read it from.
func TestSameValueFromTwoSources(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_TRUNCATION_MAX_VALUE=4096", "DD_IAST_MAX_RANGE_COUNT=100")
		return
	}
	const (
		id = "42"
		// A text of this size keeps a concatenation on the heap.
		between = "-a-text-that-is-longer-than-32-bytes-"
	)
	fromPath := taintedPart{value: id, origin: constants.OriginHttpRequestPathParameter, name: "id", source: id}
	fromQuery := taintedPart{value: id, origin: constants.OriginHttpRequestParameter, name: "id", source: id}
	cases := []struct {
		name  string
		build func(path, query string) string
		text  string
		parts []taintedPart
	}{
		{"path-parameter", func(path, _ string) string { return path }, id, []taintedPart{fromPath}},
		{"query-parameter", func(_, query string) string { return query }, id, []taintedPart{fromQuery}},
		{"concatenation", func(path, query string) string { return path + between + query }, id + between + id, []taintedPart{fromPath, fromQuery}},
		{"sprintf-path-parameter", func(path, _ string) string { return fmt.Sprintf("id=%s;", path) }, "id=" + id + ";", []taintedPart{fromPath}},
		{"sprintf-query-parameter", func(_, query string) string { return fmt.Sprintf("id=%s;", query) }, "id=" + id + ";", []taintedPart{fromQuery}},
		{"sprintf-both", func(path, query string) string { return fmt.Sprintf("%s|%5s|%q", path, query, path) },
			id + "|   " + id + `|"` + id + `"`, []taintedPart{fromPath, fromQuery, fromPath}},
		// The digits have no upper case: strings.ToUpper returns the value itself.
		{"upper-path-parameter", func(path, _ string) string { return strings.ToUpper(path) }, id, []taintedPart{fromPath}},
		{"upper-both", func(path, query string) string { return strings.ToUpper(fmt.Sprintf("%s-and-%s", path, query)) },
			id + "-AND-" + id, []taintedPart{fromPath, fromQuery}},
		{"quote-both", func(path, query string) string { return strconv.Quote(query) + between + url.PathEscape(path+" ") },
			`"` + id + `"` + between + id + "%20", []taintedPart{fromQuery, fromPath}},
	}
	var failed problems
	db := sourcesDB(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/users/{id}", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		for _, c := range cases {
			if strings.HasSuffix(name, "/"+c.name) {
				runQuery(r.Context(), db, c.build(r.PathValue("id"), r.URL.Query().Get("id")))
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
			tr.do(t, request{method: http.MethodGet, target: "/users/" + id + "?id=" + id, headers: map[string]string{"X-Case": name}})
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
