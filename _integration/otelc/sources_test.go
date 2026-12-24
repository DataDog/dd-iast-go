// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"database/sql"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
)

// sourceKind is one way for a handler to get request data. The values have no "%" and no "+": a value with an
// escape is a new string, which has no taint yet.
type sourceKind struct {
	name    string
	request func(value string) request
	// read returns the value that the handler sends to the sink.
	read   func(r *http.Request) (string, error)
	origin constants.Origin
	// source is the name of the source in the report.
	source string
}

var sourceKinds = []sourceKind{
	{
		name:    "query-get",
		request: func(v string) request { return request{target: "/kind/query-get?id=" + v} },
		read:    func(r *http.Request) (string, error) { return r.URL.Query().Get("id"), nil },
		origin:  constants.OriginHttpRequestParameter, source: "id",
	},
	{
		name:    "form-value",
		request: func(v string) request { return request{target: "/kind/form-value?id=" + v} },
		read:    func(r *http.Request) (string, error) { return r.FormValue("id"), nil },
		origin:  constants.OriginHttpRequestParameter, source: "id",
	},
	{
		name: "header",
		request: func(v string) request {
			return request{target: "/kind/header", headers: map[string]string{"X-Id": v}}
		},
		read:   func(r *http.Request) (string, error) { return r.Header.Get("X-Id"), nil },
		origin: constants.OriginHttpRequestHeader, source: "X-Id",
	},
	{
		name: "cookie",
		request: func(v string) request {
			return request{target: "/kind/cookie", headers: map[string]string{"Cookie": "sid=" + v}}
		},
		read: func(r *http.Request) (string, error) {
			cookie, err := r.Cookie("sid")
			if err != nil {
				return "", err
			}
			return cookie.Value, nil
		},
		origin: constants.OriginHttpRequestCookieValue, source: "sid",
	},
	{
		name:    "path-value",
		request: func(v string) request { return request{target: "/users/" + v} },
		read:    func(r *http.Request) (string, error) { return r.PathValue("id"), nil },
		origin:  constants.OriginHttpRequestPathParameter, source: "id",
	},
	{
		name: "post-form-value",
		request: func(v string) request {
			return request{method: http.MethodPost, target: "/kind/post-form-value", contentType: "application/x-www-form-urlencoded", body: strings.NewReader("name=" + v + "&other=x")}
		},
		read:   func(r *http.Request) (string, error) { return r.PostFormValue("name"), nil },
		origin: constants.OriginHttpRequestParameter, source: "name",
	},
	{
		name: "body",
		request: func(v string) request {
			return request{method: http.MethodPost, target: "/kind/body", contentType: "text/plain", body: strings.NewReader(v)}
		},
		read: func(r *http.Request) (string, error) {
			body, err := io.ReadAll(r.Body)
			return string(body), err
		},
		origin: constants.OriginHttpRequestBody,
	},
}

// sourceKindMux returns a handler that sends the request data of each source kind to the SQL sink. The name of
// the case, in the X-Case header, ends with the name of the source kind. after runs when the query is done.
func sourceKindMux(db *sql.DB, failed *problems, after func(r *http.Request)) *http.ServeMux {
	mux := http.NewServeMux()
	serveKind := func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		for _, kind := range sourceKinds {
			if strings.HasSuffix(name, "/"+kind.name) {
				value, err := kind.read(r)
				if err != nil {
					failed.add("%s: read: %v", name, err)
				}
				runQuery(r.Context(), db, value)
				if after != nil {
					after(r)
				}
				return
			}
		}
		failed.add("%s: unknown source kind", name)
	}
	mux.HandleFunc("/kind/", serveKind)
	mux.HandleFunc("/users/{id}", serveKind)
	return mux
}

func TestSQLInjectionFromNetHTTPEndToEnd(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false")
		return
	}
	db := sourcesDB(t)
	var failed problems
	mux := sourceKindMux(db, &failed, nil)
	// The path is the whole value: the handler has its own pattern, so that no other source kind matches it.
	mux.HandleFunc("/whole-path/", func(_ http.ResponseWriter, r *http.Request) {
		tagCase(r, r.Header.Get("X-Case"))
		runQuery(r.Context(), db, r.URL.Path)
	})
	const longBody = 9000
	mux.HandleFunc("/long-body", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) != longBody {
			failed.add("%s: read %d bytes: %v", name, len(body), err)
			return
		}
		query := queryPrefix + string(body) + querySuffix //nolint:gosec // Deliberately exercise SQL injection detection.
		ranges := rangesOfString(query)
		if len(ranges) != 1 || int(ranges[0].Off) != len(queryPrefix) || ranges[0].Len != longBody || ranges[0].Origin.Owner() != heapranges.GoroutineOwner() {
			failed.add("%s: ranges of the query %+v, want one range of %d bytes of this request", name, ranges, longBody)
		}
		segments := owner.Attribute(r.Context(), unsafe.Pointer(unsafe.StringData(query)), uintptr(len(query)), nil) //nolint:gosec // The string stays live through the call.
		if len(segments) != 1 || !segments[0].Known || segments[0].Source.Origin != constants.OriginHttpRequestBody {
			failed.add("%s: sources of the query %+v, want the body", name, segments)
		}
		rows, err := db.QueryContext(r.Context(), query)
		if err == nil {
			_ = rows.Close()
		}
	})
	mux.HandleFunc("/bound", func(_ http.ResponseWriter, r *http.Request) {
		tagCase(r, r.Header.Get("X-Case"))
		rows, err := db.QueryContext(r.Context(), "SELECT * FROM t WHERE c = ?", r.URL.Query().Get("id"))
		if err == nil {
			_ = rows.Close()
		}
	})

	a := startAgent(t, true)
	type expectation struct {
		name, text string
		part       *taintedPart
	}
	var want []expectation
	for _, tr := range transports(t, mux) {
		send := func(name string, r request) string {
			name = tr.name + "/" + name
			if r.headers == nil {
				r.headers = map[string]string{}
			}
			r.headers["X-Case"] = name
			tr.do(t, r)
			return name
		}
		for _, kind := range sourceKinds {
			value := kind.name + "-value-" + tr.name
			name := send(kind.name, kind.request(value))
			want = append(want, expectation{name, queryPrefix + value + querySuffix, &taintedPart{value: value, origin: kind.origin, name: kind.source, source: value}})
		}
		path := "/whole-path/value-" + tr.name
		name := send("whole-path", request{target: path})
		want = append(want, expectation{name, queryPrefix + path + querySuffix, &taintedPart{value: path, origin: constants.OriginHttpRequestPath, source: path}})

		body := strings.Repeat("long-body-"+tr.name+"-", longBody)[:longBody]
		name = send("long-body", request{method: http.MethodPost, target: "/long-body", contentType: "text/plain", body: strings.NewReader(body)})
		// The report keeps the first 250 characters of a value.
		want = append(want, expectation{name, queryPrefix + body[:250] + querySuffix, &taintedPart{value: body[:250], origin: constants.OriginHttpRequestBody, source: body[:250]}})

		name = send("bound", request{target: "/bound?id=bound-value-" + tr.name})
		want = append(want, expectation{name: name})
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	for _, expected := range want {
		span := spanOf(t, sent, expected.name)
		if expected.part == nil {
			checkNoFinding(t, expected.name, span, constants.VulnerabilityTypeSqlInjection)
			continue
		}
		checkFinding(t, expected.name, span, constants.VulnerabilityTypeSqlInjection, expected.text, *expected.part)
		if !strings.Contains(expected.name, "long-body") && !sourcesDriver.received(expected.text) {
			t.Errorf("%s: the query did not reach the driver", expected.name)
		}
	}
}

func TestCommandInjectionFromNetHTTPEndToEnd(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false")
		return
	}
	echo, err := exec.LookPath("echo")
	if err != nil {
		t.Fatal(err)
	}
	var failed problems
	handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		value := r.URL.Query().Get("id")
		if r.URL.Path == "/clean" {
			value = "clean-argument"
		}
		if err := exec.Command("echo", value).Run(); err != nil { //nolint:gosec // The test checks untrusted command arguments.
			failed.add("%s: echo: %v", name, err)
		}
	})
	a := startAgent(t, true)
	var names []string
	for _, tr := range transports(t, handler) {
		value := "command-value-" + tr.name
		tr.do(t, request{target: "/?id=" + value, headers: map[string]string{"X-Case": tr.name}})
		tr.do(t, request{target: "/clean?id=" + value, headers: map[string]string{"X-Case": tr.name + "/clean"}})
		names = append(names, tr.name)
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	for _, name := range names {
		value := "command-value-" + name
		checkFinding(t, name, spanOf(t, sent, name), constants.VulnerabilityTypeCommandInjection, echo+" "+value,
			taintedPart{value: value, origin: constants.OriginHttpRequestParameter, name: "id", source: value})
		checkNoFinding(t, name+"/clean", spanOf(t, sent, name+"/clean"), constants.VulnerabilityTypeCommandInjection)
	}
}

// TestExecutedSourceCountsEachRead checks the executed source metric for a request that reads each value 2
// times: each accessor call counts, and the body counts 1 time for the request.
func TestExecutedSourceCountsEachRead(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on")
		return
	}
	const bodySize, bufferSize = 64 << 10, 512
	var failed problems
	// A request gets an owner only with a tracer.
	startAgent(t, true)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /users/{id}", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		for range 2 {
			cookie, err := r.Cookie("sid")
			if err != nil || cookie.Value != "cookie-value" || r.FormValue("form") != "form-value" || r.URL.Query().Get("query") != "query-value" || r.PathValue("id") != "user-42" {
				failed.add("%s: unexpected request data", name)
			}
		}
		size, reads := 0, 0
		for buffer := make([]byte, bufferSize); ; {
			n, err := r.Body.Read(buffer)
			size += n
			if n != 0 {
				reads++
			}
			if err != nil {
				break
			}
		}
		if size != bodySize || reads < bodySize/bufferSize {
			failed.add("%s: %d reads returned %d bytes of the body", name, reads, size)
		}
	})
	for _, tr := range transports(t, mux) {
		before := make(map[constants.Origin]uint64)
		for origin, counter := range telemetry.ExecutedSource.Each {
			before[origin] = counter.Load()
		}
		tr.do(t, request{
			method: http.MethodPost, target: "/users/user-42?form=form-value&query=query-value", contentType: "text/plain",
			body: strings.NewReader(strings.Repeat("b", bodySize)), headers: map[string]string{"X-Case": tr.name, "Cookie": "sid=cookie-value"},
		})
		want := map[constants.Origin]uint64{
			constants.OriginHttpRequestParameter: 4, constants.OriginHttpRequestCookieValue: 2, constants.OriginHttpRequestPathParameter: 2,
			constants.OriginHttpRequestBody: 1, constants.OriginHttpRequestUri: 1, constants.OriginHttpRequestPath: 1,
			constants.OriginHttpRequestQuery: 1, constants.OriginHttpRequestHeader: 1,
		}
		for origin, counter := range telemetry.ExecutedSource.Each {
			if got := counter.Load() - before[origin]; got != want[origin] {
				t.Errorf("%s: %d executed sources of %v, want %d", tr.name, got, origin, want[origin])
			}
		}
	}
	failed.check(t)
}
