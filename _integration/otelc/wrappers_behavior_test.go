// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	propagationcontrol "github.com/DataDog/dd-iast-go/internal/taint/propagation/testcontrol"
	sourcescontrol "github.com/DataDog/dd-iast-go/internal/taint/sources/testcontrol"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
)

var updateWrapperBehavior = flag.Bool("update-wrapper-behavior", false, "write the behavior golden of the wrappers; the build must not be instrumented")

const (
	// rangesHeader has the number of ranges of the texts that only a propagation wrapper can taint. originHeader
	// has the origin of the main value of the request.
	rangesHeader = "X-Wrapper-Ranges"
	originHeader = "X-Value-Origin"
)

// behaviorRequests returns the requests of the behavior table. Together, their handler calls each hooked
// function of the standard library on request data. A change that adds a wrapper adds its calls to
// behaviorOf, and a request here when the calls need one.
func behaviorRequests(t *testing.T) map[string]request {
	large := strings.Repeat("a large field. ", 400)
	form, _ := multipartRequest(t, "/behavior/user-9?q=query-of-the-form",
		formPart{name: "field", content: "field-value"}, formPart{name: "field", content: "second-value"}, formPart{name: "large", content: large},
		formPart{name: "upload", file: "upload.txt", content: "the content of the file"})
	return map[string]request{
		"query": {target: "/behavior/user-7?q=query-value&q=second&empty=", headers: map[string]string{"Cookie": "sid=cookie-value; other=x; sid=again"}},
		"form": {
			method: http.MethodPost, target: "/behavior/user-8?q=query-of-the-form", contentType: "application/x-www-form-urlencoded",
			body: strings.NewReader("name=form-value&q=form-q&other=x"),
		},
		"multipart": form,
		"json": {
			method: http.MethodPost, target: "/behavior/user-11", contentType: "application/json",
			body: strings.NewReader(`{"name":"json-value","escaped":"a\tb \u00e9","count":"7","tags":["x","y"]} {"name":"second-document","large":"` + large + `"}`),
		},
		"body": {
			method: http.MethodPost, target: "/behavior/user-10", contentType: "text/plain",
			body: strings.NewReader("first line of the body\nsecond line, which is longer than the buffer of the reader\n" + large),
		},
	}
}

// behaviorKept keeps the buffers of the handler on the heap: a range is on heap memory only.
var behaviorKept [][]byte

// behaviorOf reads the data of the request with each accessor, and gives the main value of the request to
// each wrapped function. It returns 1 line for each result, the main value, and the texts that only a wrapper
// can taint.
func behaviorOf(r *http.Request) (lines []string, value string, wrapped []string) {
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	short := func(text string) string {
		if len(text) > 80 {
			return fmt.Sprintf("%d bytes, %q...%q", len(text), text[:20], text[len(text)-20:])
		}
		return strconv.Quote(text)
	}
	decoded := ""
	value = r.URL.Query().Get("q")
	add("query %s, path %s", short(value), short(r.PathValue("id")))
	cookie, err := r.Cookie("sid")
	if cookie != nil {
		add("cookie %s", short(cookie.Value))
	}
	add("cookie error %v, %d cookies, %d named", err, len(r.Cookies()), len(r.CookiesNamed("sid")))
	switch contentType := r.Header.Get("Content-Type"); {
	case strings.HasPrefix(contentType, "multipart/"):
		add("parse %v", r.ParseMultipartForm(64)) //nolint:gosec // The server gets only the requests of the test.
		var names []string
		for name := range r.MultipartForm.Value {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			for _, field := range r.MultipartForm.Value[name] {
				add("field %s=%s", name, short(field))
			}
		}
		file, header, err := r.FormFile("upload")
		add("file %v", err)
		if err == nil {
			content, err := io.ReadAll(file)
			add("file %s of %d bytes: %s %v", short(header.Filename), header.Size, short(string(content)), err)
		}
		value = r.PostFormValue("field")
		add("form values %s %s %s", short(r.FormValue("q")), short(value), short(r.PostForm.Get("large")))
	case contentType == "application/x-www-form-urlencoded":
		value = r.PostFormValue("name")
		add("form values %s %s %s", short(r.FormValue("q")), short(value), short(r.PostForm.Get("q")))
	case contentType == "application/json":
		var record struct {
			Name    string   `json:"name"`
			Escaped string   `json:"escaped"`
			Count   int      `json:"count,string"`
			Tags    []string `json:"tags"`
		}
		decoder := json.NewDecoder(r.Body)
		err := decoder.Decode(&record)
		add("record %s %s %d %v %v", short(record.Name), short(record.Escaped), record.Count, record.Tags, err)
		rest, err := io.ReadAll(io.MultiReader(decoder.Buffered(), r.Body))
		add("rest of %d bytes %v", len(rest), err)
		var second map[string]any
		err = json.Unmarshal(rest, &second)
		large, _ := second["large"].(string)
		add("second %v %s %v", second["name"], short(large), err)
		value = record.Name
		decoded = record.Escaped
	case r.Method == http.MethodPost:
		reader := bufio.NewReaderSize(r.Body, 16)
		first, err := reader.ReadString('\n')
		add("first line %s %v", short(first), err)
		start := make([]byte, 8)
		behaviorKept = append(behaviorKept[:0], start)
		n, err := reader.Read(start)
		add("read %s %v", short(string(start[:n])), err)
		second, err := reader.ReadBytes('\n')
		add("second line %s %v", short(string(second)), err)
		rest, err := io.ReadAll(reader)
		add("rest %s %v", short(string(rest)), err)
		value = strings.TrimSuffix(first, "\n")
	}

	hexadecimal := fmt.Sprintf("%x", value)
	upper := strings.ToUpper(value)
	add("fmt %s", short(fmt.Sprintf("%s|%q|%10.3s|%-12v|%s", value, value, value, value, hexadecimal)))
	var builder strings.Builder
	builder.WriteString(value)
	builder.Write([]byte("+" + value))
	replaced := strings.NewReplacer("a", "<a>", "e", "").Replace(value)
	add("strings %s %s %s %s", short(upper), short(builder.String()), short(replaced), short(strings.Map(unicode.ToTitle, value)))
	var buffer bytes.Buffer
	_, err = buffer.ReadFrom(strings.NewReader(value))
	buffer.WriteString("|")
	buffer.Write(bytes.ToUpper([]byte(value)))
	joined := bytes.Join([][]byte{[]byte(value), bytes.Repeat([]byte(value[:2]), 2)}, []byte("&"))
	add("bytes %s %v %s", short(buffer.String()), err, short(string(joined)))
	copied := make([]byte, 16)
	behaviorKept = append(behaviorKept, copied)
	n, err := strings.NewReader(value).Read(copied[:8])
	m, _ := bytes.NewReader([]byte(value)).ReadAt(copied[8:], 2)
	fromReaders := string(copied[:n]) + "/" + string(copied[8:8+m])
	add("readers %s %v", short(fromReaders), err)
	quoted := strconv.Quote(value)
	escaped := url.QueryEscape(value + " /")
	unescaped, err := url.QueryUnescape(escaped)
	add("strconv and url %s %s %s %v", short(quoted), short(escaped), short(unescaped), err)
	// decoded is the text of a JSON string with an escape: its bytes are new bytes that only the JSON wrappers
	// can taint.
	return lines, value, []string{hexadecimal, upper, replaced, fromReaders, quoted, escaped, decoded}
}

// TestWrappersKeepBehavior compares what a handler gets from each accessor of the request and from each wrapped
// function of the standard library with a table that a build with no instrumentation made, with real requests
// over HTTP/1 and HTTP/2. In an instrumented build the request data is tainted, so each wrapper does its range
// work. The table is also the same in a process where a start check turned wrappers off.
func TestWrappersKeepBehavior(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/behavior/{id}", func(w http.ResponseWriter, r *http.Request) {
		lines, value, wrapped := behaviorOf(r)
		ranges := 0
		for _, text := range wrapped {
			ranges += len(rangesOfString(text))
		}
		w.Header().Set(rangesHeader, strconv.Itoa(ranges))
		if value != "" {
			if segments := owner.Attribute(r.Context(), unsafe.Pointer(unsafe.StringData(value)), uintptr(len(value)), nil); len(segments) == 1 { //nolint:gosec // The string stays live through the call.
				w.Header().Set(originHeader, segments[0].Source.Origin.String())
			}
		}
		runtime.KeepAlive(value)
		_, _ = io.WriteString(w, strings.Join(lines, "\n")+"\n") //nolint:gosec // Only the test reads the response.
	})
	requests := behaviorRequests(t)
	var names []string
	for name := range requests {
		names = append(names, name)
	}
	sort.Strings(names)
	path := filepath.Join("testdata", "wrappers-behavior.golden")
	// table sends each request, and returns the lines of the handler with the response headers of each request.
	table := func(tr transport) (string, map[string]http.Header) {
		t.Helper()
		var text strings.Builder
		headers := make(map[string]http.Header)
		for _, name := range names {
			r := requests[name]
			if seeker, ok := r.body.(io.Seeker); ok {
				if _, err := seeker.Seek(0, io.SeekStart); err != nil {
					t.Fatal(err)
				}
			}
			body, header, err := tr.exchange(r)
			if err != nil {
				t.Fatal(err)
			}
			headers[name] = header
			for _, line := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
				fmt.Fprintf(&text, "%s\t%s\n", name, line)
			}
		}
		return text.String(), headers
	}
	compare := func(when, got string) {
		t.Helper()
		want, err := os.ReadFile(path) //nolint:gosec // The path is a fixed test input.
		if err != nil {
			t.Fatal(err)
		}
		wanted := strings.Split(string(want), "\n")
		for i, line := range strings.Split(got, "\n") {
			if i >= len(wanted) || line != wanted[i] {
				t.Fatalf("%s: line %d: %s\nwant: %s", when, i+1, line, strings.Join(wanted[min(i, len(wanted)):min(i+1, len(wanted))], ""))
			}
		}
		if len(wanted) < 30 {
			t.Fatalf("the table has %d lines", len(wanted))
		}
	}
	if !build.Instrumented() {
		got, _ := table(serve(t, httptrace.WrapHandler(mux, "test", "test"), false))
		if *updateWrapperBehavior {
			if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		compare("no instrumentation", got)
		return
	}
	const multipartOrigin = "http.request.multipart.parameter"
	if constants.OriginHttpRequestMultipartParameter.String() != multipartOrigin {
		t.Fatalf("the multipart origin is %v", constants.OriginHttpRequestMultipartParameter)
	}
	// states are the states of the wrappers. stop turns wrappers off, and reports whether it did. wrappers
	// tells if the propagation wrappers still give ranges, and multipart if a field of a form still has its
	// origin: the bytes of a field go through the wrappers of bufio and bytes.
	states := []struct {
		name                string
		stop                func() bool
		logged              []string
		wrappers, multipart bool
	}{
		{name: "on", stop: func() bool { return true }, wrappers: true, multipart: true},
		{
			name: "form-hook-off", wrappers: true,
			stop: func() bool {
				sourcescontrol.RestartMultipart("go1.25.0")
				return !sourcescontrol.MultipartReady()
			},
			logged: []string{"mime/multipart form sources disabled: unsupported Go version go1.25.0"},
		},
		{name: "readall-off", stop: propagationcontrol.StopReadAll, logged: []string{"io.ReadAll taint propagation disabled: self-test"}, wrappers: true, multipart: true},
		{
			name: "layout", stop: func() bool { return !propagationcontrol.RestartWrappers("layout") },
			logged: []string{
				"fmt taint propagation disabled: the fields of", "strings taint propagation disabled: the fields of",
				"bytes taint propagation disabled: the fields of", "bufio taint propagation disabled: the fields of",
				"taint propagation disabled: the fields of json.Decoder",
			},
		},
		{
			name: "minor", stop: func() bool { return !propagationcontrol.RestartWrappers("minor") },
			logged: []string{
				"fmt taint propagation disabled: unsupported Go version go1.25.0", "strconv taint propagation disabled: unsupported Go version go1.25.0",
				"net/url taint propagation disabled: unsupported Go version go1.25.0",
			},
		},
	}
	mode := childMode(t)
	if mode == "" {
		// Each state has its own process. A start check writes the state of the wrappers with no lock, as the
		// start of an application does: it must run before the process has a connection, whose reader uses a
		// wrapper in another goroutine.
		for _, state := range states {
			out := runChild(t, state.name)
			for _, logged := range state.logged {
				if !strings.Contains(out, logged) {
					t.Errorf("%s: the child did not log %q:\n%s", state.name, logged, out)
				}
			}
		}
		return
	}
	for _, state := range states {
		if state.name != mode {
			continue
		}
		if !propagationcontrol.WrappersReady() || !sourcescontrol.MultipartReady() {
			t.Fatal("the wrappers are not on")
		}
		if !state.stop() {
			t.Fatalf("%s: the wrappers are on", state.name)
		}
		startAgent(t, true)
		for _, tr := range transports(t, mux) {
			got, headers := table(tr)
			compare(state.name+", "+tr.name, got)
			for _, name := range names {
				if ranges := headers[name].Get(rangesHeader); (ranges != "0") != state.wrappers {
					t.Errorf("%s, %s, %s: %s ranges on the texts that only a wrapper taints", state.name, tr.name, name, ranges)
				}
			}
			if origin := headers["multipart"].Get(originHeader); (origin == multipartOrigin) != state.multipart {
				t.Errorf("%s, %s: the field of the form has the origin %q", state.name, tr.name, origin)
			}
		}
		return
	}
	t.Fatalf("unknown state %q", mode)
}
