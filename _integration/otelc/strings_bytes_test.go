// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bytes"
	"fmt"
	htmltemplate "html/template"
	"io"
	"math"
	"net/http"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	texttemplate "text/template"
	"unsafe"

	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

// TestReplaceFunctionsAndTemplates checks that a query that a replace function or a template builds from
// request data gives a finding with the exact tainted parts and their sources.
func TestReplaceFunctionsAndTemplates(t *testing.T) {
	if childMode(t) == "" {
		// The evidence shows every range in full: no query of this test has more characters or more parts.
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_TRUNCATION_MAX_VALUE=4096", "DD_IAST_MAX_RANGE_COUNT=100")
		return
	}
	const v, w = reportQueryValue, reportHeaderValue
	fromQuery := func(value string) taintedPart {
		return taintedPart{value: value, origin: constants.OriginHttpRequestParameter, name: "v", source: v}
	}
	fromHeader := func(value string) taintedPart {
		return taintedPart{value: value, origin: constants.OriginHttpRequestHeader, name: "X-W", source: w}
	}
	// limited gives a replace function its number of replacements.
	limited := func(replace func(s, old, replacement string, n int) string, n int) func(s, old, replacement string) string {
		return func(s, old, replacement string) string { return replace(s, old, replacement, n) }
	}
	bytesReplace := func(s, old, replacement string, n int) string {
		return string(bytes.Replace([]byte(s), []byte(old), []byte(replacement), n))
	}
	// Each replace function of strings has the same result as the function of bytes.
	replacers := []struct {
		name                  string
		first, two, none, all func(s, old, replacement string) string
	}{
		{"strings", limited(strings.Replace, 1), limited(strings.Replace, 2), limited(strings.Replace, 0), strings.ReplaceAll},
		{"bytes", limited(bytesReplace, 1), limited(bytesReplace, 2), limited(bytesReplace, 0),
			func(s, old, replacement string) string {
				return string(bytes.ReplaceAll([]byte(s), []byte(old), []byte(replacement)))
			}},
	}
	type replaceCase struct {
		name  string
		build func(v, w string) string
		text  string
		parts []taintedPart
	}
	var cases []replaceCase
	for _, r := range replacers {
		cases = append(cases,
			// The value of the request is the template, and the new value is a constant.
			replaceCase{r.name + "-tainted-template", func(v, _ string) string { return r.all(v, "mno", "<constant>") },
				v[:12] + "<constant>" + v[15:], []taintedPart{fromQuery(v[:12]), fromQuery(v[15:])}},
			replaceCase{r.name + "-first-match", func(v, _ string) string { return r.first(v+v, "mno", "-") },
				v[:12] + "-" + v[15:] + v, []taintedPart{fromQuery(v[:12]), fromQuery(v[15:] + v)}},
			replaceCase{r.name + "-two-sources", func(v, w string) string { return r.all(r.all("id={v};name={w};", "{v}", v), "{w}", w) },
				"id=" + v + ";name=" + w + ";", []taintedPart{fromQuery(v), fromHeader(w)}},
			replaceCase{r.name + "-tainted-new-value", func(v, w string) string { return r.all(v, "mno", w) },
				v[:12] + w + v[15:], []taintedPart{fromQuery(v[:12]), fromHeader(w), fromQuery(v[15:])}},
			replaceCase{r.name + "-no-match", func(v, w string) string { return r.all(v, "not-in-the-value", w) }, v, []taintedPart{fromQuery(v)}},
			replaceCase{r.name + "-no-replacement", func(v, w string) string { return r.none(v, "mno", w) }, v, []taintedPart{fromQuery(v)}},
			replaceCase{r.name + "-empty-old-value", func(v, _ string) string { return r.two(v, "", "<>") },
				"<>" + v[:1] + "<>" + v[1:], []taintedPart{fromQuery(v[:1]), fromQuery(v[1:])}},
			replaceCase{r.name + "-tainted-old-value", func(v, _ string) string { return r.all("a clean text with spaces, of more than 32 bytes", " ", v[:2]) },
				"a" + v[:2] + "clean" + v[:2] + "text" + v[:2] + "with" + v[:2] + "spaces," + v[:2] + "of" + v[:2] + "more" + v[:2] + "than" + v[:2] + "32" + v[:2] + "bytes",
				[]taintedPart{fromQuery(v[:2]), fromQuery(v[:2]), fromQuery(v[:2]), fromQuery(v[:2]), fromQuery(v[:2]), fromQuery(v[:2]), fromQuery(v[:2]), fromQuery(v[:2]), fromQuery(v[:2])}},
		)
	}
	type templateData struct{ V, W string }
	text := texttemplate.Must(texttemplate.New("query").Parse("id={{.V}};name={{.W}};"))
	html := htmltemplate.Must(htmltemplate.New("query").Parse("id={{.V}};name={{.W}};"))
	cases = append(cases,
		replaceCase{"text-template-to-a-builder", func(v, w string) string {
			var b strings.Builder
			if err := text.Execute(&b, templateData{V: v, W: w}); err != nil {
				return err.Error()
			}
			return b.String()
		}, "id=" + v + ";name=" + w + ";", []taintedPart{fromQuery(v), fromHeader(w)}},
		replaceCase{"text-template-to-a-buffer", func(v, w string) string {
			var b bytes.Buffer
			if err := text.Execute(&b, templateData{V: v, W: w}); err != nil {
				return err.Error()
			}
			return b.String()
		}, "id=" + v + ";name=" + w + ";", []taintedPart{fromQuery(v), fromHeader(w)}},
		replaceCase{"html-template-to-a-builder", func(v, w string) string {
			var b strings.Builder
			if err := html.Execute(&b, templateData{V: v, W: w}); err != nil {
				return err.Error()
			}
			return b.String()
		}, "id=" + v + ";name=" + w + ";", []taintedPart{fromQuery(v), fromHeader(w)}},
		// The escaper of the template copies the parts of the value around the character that it replaces.
		replaceCase{"html-template-with-an-escape", func(v, w string) string {
			var b strings.Builder
			if err := html.Execute(&b, templateData{V: v[:10] + "<" + v[10:], W: w}); err != nil {
				return err.Error()
			}
			return b.String()
		}, "id=" + v[:10] + "&lt;" + v[10:] + ";name=" + w + ";", []taintedPart{fromQuery(v[:10]), fromQuery(v[10:]), fromHeader(w)}},
		// The title function changes the first letter: its result names no source, and the report does not show it.
		// The finding comes from the other value.
		//nolint:staticcheck // The test checks the result of a deprecated function that applications still call.
		replaceCase{"strings-title", func(v, w string) string { return strings.Title(v) + "|" + w }, "|" + w, []taintedPart{fromHeader(w)}},
	)
	db := sourcesDB(t)
	var failed problems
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

// builtText returns a new string with the text, in the buffer of a strings.Builder.
//
//go:noinline
func builtText(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	b.WriteString(text)
	return b.String()
}

// taintedAddress builds a string with the tainted text in a strings.Builder, and returns its address, or 0 when
// the string has no range. The string is dead when the function returns.
//
//go:noinline
func taintedAddress(text string) uintptr {
	tainted := builtText(text)
	if len(rangesOfString(tainted)) != 1 {
		return 0
	}
	return uintptr(unsafe.Pointer(unsafe.StringData(tainted))) //nolint:gosec // The address is only compared.
}

// TestBuilderViewAfterAddressReuse checks that a string of a strings.Builder never has the taint of an earlier
// value: not when its memory is the memory of a dead tainted string, and not when 1 builder serves 2 requests.
func TestBuilderViewAfterAddressReuse(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_DEDUPLICATION_ENABLED=false")
		return
	}
	db := sourcesDB(t)
	var failed problems
	a := startAgent(t, true)
	d := &director{}
	var checks []func(sent []sentSpan)
	for _, tr := range []transport{serve(t, httptrace.WrapHandler(d, "test", "test"), false), serve(t, httptrace.WrapHandler(d, "test", "test"), true)} {
		name := func(scenario string) string { return tr.name + "/" + scenario }
		query := func(value string) request { return request{method: http.MethodGet, target: "/?v=" + value} }
		finding := func(scenario, text string, parts ...taintedPart) {
			checks = append(checks, func(sent []sentSpan) {
				checkFinding(t, name(scenario), spanOf(t, sent, name(scenario)), constants.VulnerabilityTypeSqlInjection, queryPrefix+text+querySuffix, parts...)
			})
		}
		clean := func(scenario string) {
			checks = append(checks, func(sent []sentSpan) {
				checkNoFinding(t, name(scenario), spanOf(t, sent, name(scenario)), constants.VulnerabilityTypeSqlInjection)
			})
		}

		// A tainted string dies, and a clean string of a builder gets its memory.
		dead := longValue("dead-tainted-value")
		d.serve(t, tr, name("reuse"), query(dead), func(r *http.Request) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			defer debug.SetGCPercent(debug.SetGCPercent(-1))
			defer debug.SetMemoryLimit(debug.SetMemoryLimit(math.MaxInt64))
			// The memory of a dead object goes back to the thread that asks for it first.
			const attempts = 200
			for range attempts {
				address := taintedAddress(r.URL.Query().Get("v"))
				if address == 0 {
					failed.add("%s: the first value is not tainted", name("reuse"))
					return
				}
				runtime.GC()
				runtime.GC()
				var kept []string
				for range 4096 {
					next := builtText("a-clean-text-with-the-size-of-the-dead-value-48b")
					if uintptr(unsafe.Pointer(unsafe.StringData(next))) != address { //nolint:gosec // The address is only compared.
						kept = append(kept, next)
						continue
					}
					if ranges := rangesOfString(next); len(ranges) != 0 {
						failed.add("%s: a clean value at the address of a dead tainted value has the ranges %+v", name("reuse"), ranges)
					}
					runQuery(r.Context(), db, next)
					return
				}
				runtime.KeepAlive(kept)
			}
			failed.add("%s: no clean value got the address of the dead tainted value in %d attempts", name("reuse"), attempts)
		})
		clean("reuse")

		// 1 builder gets a value of each of 3 requests. A request ends before the next one starts.
		first, second := longValue("builder-first-request"), longValue("builder-second-request")
		var shared strings.Builder
		d.serve(t, tr, name("shared/first"), query(first), func(r *http.Request) {
			shared.WriteString(r.URL.Query().Get("v"))
			runQuery(r.Context(), db, shared.String())
		})
		finding("shared/first", first, taintedPart{value: first, origin: constants.OriginHttpRequestParameter, name: "v", source: first})
		d.serve(t, tr, name("shared/second"), query(second), func(r *http.Request) {
			shared.WriteString("|")
			shared.WriteString(r.URL.Query().Get("v"))
			runQuery(r.Context(), db, shared.String())
		})
		// The value of the first request is in the query. It names no source of this request, and the report does
		// not show it.
		checks = append(checks, func(sent []sentSpan) {
			if span := spanOf(t, sent, name("shared/second")); bytes.Contains(span.raw, []byte(first)) {
				t.Errorf("%s: the span has %q, which is data of another request", name("shared/second"), first)
			}
		})
		finding("shared/second", "|"+second, taintedPart{value: second, origin: constants.OriginHttpRequestParameter, name: "v", source: second})
		d.serve(t, tr, name("shared/third"), query("unused"), func(r *http.Request) {
			shared.WriteString("|a-clean-text")
			runQuery(r.Context(), db, shared.String())
			// A builder that starts again has a new buffer.
			shared.Reset()
			shared.WriteString("a-clean-text-in-a-new-buffer-of-more-than-32-bytes")
			runQuery(r.Context(), db, shared.String())
		})
		clean("shared/third")
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	for _, check := range checks {
		check(sent)
	}
}

// heapBytes returns an empty slice with room for size bytes on the heap: taint is not tracked on the stack.
//
//go:noinline
func heapBytes(size int) []byte { return make([]byte, 0, size) }

// TestBufferOverRecycledSlice checks that a bytes.Buffer over a slice that holds data of another request, which
// is still open, gives its content the sources of its writes only.
func TestBufferOverRecycledSlice(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_DEDUPLICATION_ENABLED=false", "DD_IAST_VULNERABILITIES_PER_REQUEST=10")
		return
	}
	db := sourcesDB(t)
	var failed problems
	a := startAgent(t, true)
	d := &director{}
	var checks []func(sent []sentSpan)
	for _, tr := range []transport{serve(t, httptrace.WrapHandler(d, "test", "test"), false), serve(t, httptrace.WrapHandler(d, "test", "test"), true)} {
		name := func(scenario string) string { return tr.name + "/" + scenario }
		// A request reports 1 finding for 1 place in the code: each step that the test checks is 1 request with
		// 1 query.
		finding := func(scenario string, foreign string, parts ...taintedPart) {
			checks = append(checks, func(sent []sentSpan) {
				span := spanOf(t, sent, name(scenario))
				if len(parts) == 0 {
					checkNoFinding(t, name(scenario), span, constants.VulnerabilityTypeSqlInjection)
				} else {
					event, _ := span.event(t)
					found := findingsOf(event, constants.VulnerabilityTypeSqlInjection)
					if len(found) != 1 {
						t.Errorf("%s: %d findings, want 1: %+v", name(scenario), len(found), event)
					} else if _, got := evidenceOf(event, found[0]); fmt.Sprint(got) != fmt.Sprint(parts) {
						t.Errorf("%s: tainted parts %+v, want %+v", name(scenario), got, parts)
					}
				}
				if bytes.Contains(span.raw, []byte(foreign)) {
					t.Errorf("%s: the span has %q, which is data of another request", name(scenario), foreign)
				}
			})
		}
		read := func(r *http.Request, buffer []byte) {
			if _, err := io.ReadFull(r.Body, buffer); err != nil {
				failed.add("%s: body read: %v", r.Header.Get("X-Case"), err)
			}
		}
		sink := func(r *http.Request, value []byte) { runQuery(r.Context(), db, string(value)) }
		// other runs 1 step in a request that is not the owner of the arrays. The step gets the body of its request.
		other := func(scenario, body string, step func(r *http.Request, mine []byte)) {
			d.serve(t, tr, name(scenario), post(body), func(r *http.Request) {
				mine := make([]byte, len(body))
				read(r, mine)
				step(r, mine)
			})
		}

		owner := longValue("recycled-owner-body")
		size := len(owner)
		// The first request reads its body into 4 arrays, and stays open.
		var written, copied, rewritten, single [48]byte
		first := d.hold(t, tr, name("owner"), post(strings.Repeat(owner, 4)))
		first.run(func(r *http.Request) {
			for _, array := range [][]byte{written[:], copied[:], rewritten[:], single[:]} {
				read(r, array)
				if len(rangesOfString(string(array))) != 1 {
					failed.add("%s: an array has no range after the body read", name("owner"))
				}
			}
		})
		// A write of the buffer replaces the ranges of the first request with the ranges of its input.
		write := longValue("recycled-write-body")
		other("write", write, func(r *http.Request, mine []byte) {
			over := bytes.NewBuffer(written[:0])
			over.Write(mine)
			sink(r, over.Bytes())
		})
		finding("write", owner, taintedPart{value: write, origin: constants.OriginHttpRequestBody, source: write})
		// A copy with no hook keeps the ranges of the first request. They name no source of this request, and
		// the bytes are no longer the bytes that the first request read.
		other("copy", longValue("recycled-copy-body"), func(r *http.Request, mine []byte) {
			copy(copied[:], mine)
			sink(r, copied[:])
		})
		finding("copy", owner)
		// A clean write of the same length leaves no range. The same for single bytes that the buffer writes after
		// it dropped its content: they copy no memory.
		other("clean", longValue("recycled-clean-body"), func(r *http.Request, _ []byte) {
			clean := bytes.NewBuffer(rewritten[:0])
			clean.WriteString("a-clean-text-with-the-size-of-the-body-48-bytes!")
			bytewise := bytes.NewBuffer(single[:])
			bytewise.Reset()
			for range size {
				bytewise.WriteByte('.')
			}
			sink(r, append(clean.Bytes(), bytewise.Bytes()...))
		})
		finding("clean", owner)
		// The buffer moves its unread content to the start of its array: the 2 parts overlap.
		moved := longValue("recycled-moved-body")
		other("move", moved, func(r *http.Request, mine []byte) {
			buffer := bytes.NewBuffer(heapBytes(128))
			buffer.WriteString(strings.Repeat("-", 72))
			buffer.Write(mine)
			buffer.Next(80)
			buffer.WriteString("-a-clean-tail-of-24bytes")
			if cap(buffer.Bytes()) != 128 {
				failed.add("%s: the buffer did not move its content to the start of its array", name("move"))
			}
			sink(r, buffer.Bytes())
		})
		finding("move", owner, taintedPart{value: moved[8:], origin: constants.OriginHttpRequestBody, source: moved})
		// The first request uses its 4 arrays again, after the other requests changed them: no byte in them is
		// a byte of its body with its range.
		first.run(func(r *http.Request) {
			sink(r, slices.Concat(written[:], copied[:], rewritten[:], single[:]))
		})
		first.release()
		finding("owner", write)
		// The same body gives a finding when no other request changes the array.
		control := longValue("recycled-control-body")
		other("control", control, func(r *http.Request, mine []byte) { sink(r, mine) })
		finding("control", owner, taintedPart{value: control, origin: constants.OriginHttpRequestBody, source: control})
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	for _, check := range checks {
		check(sent)
	}
}
