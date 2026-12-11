// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sourcestest

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/instrumentation/httptrace"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
)

// runChild runs the test again in a child process, with taint tracking on or off. It reports whether the
// caller is that child.
func runChild(t *testing.T, tracking bool) bool {
	t.Helper()
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("taint tracking is not supported on this platform")
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if (setting.Key == "-asan" || setting.Key == "-msan") && setting.Value == "true" {
				t.Skip("taint tracking is not supported with this sanitizer")
			}
		}
	}
	if mode := os.Getenv("SOURCES_TEST_CHILD"); mode != "" {
		if heapranges.Enabled() != (mode == "on") {
			t.Fatalf("taint tracking enabled = %t in the %q child", heapranges.Enabled(), mode)
		}
		return mode == map[bool]string{true: "on", false: "off"}[tracking]
	}
	mode := map[bool]string{true: "on", false: "off"}[tracking]
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^" + t.Name() + "$", "-test.v"}, childCoverage()...)...) //nolint:gosec // The test runs its own binary.
	cmd.Env = append(os.Environ(), "SOURCES_TEST_CHILD="+mode, "DD_IAST_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100",
		fmt.Sprintf("%s=%t", heapranges.EnvVarTrackingEnabled, tracking))
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("child with taint tracking %s did not pass: %v\n%s", mode, err, out)
	}
	return false
}

// traced serves requests as the dd-trace-go net/http integration does.
func traced(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rw, rt, after, handled := httptrace.BeforeHandle(nil, w, r)
		defer after()
		if !handled {
			handler.ServeHTTP(rw, rt)
		}
	})
}

type failures struct {
	mu sync.Mutex
	// +checklocks:mu
	list []string
}

func (f *failures) add(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.list = append(f.list, fmt.Sprintf(format, args...))
}

func (f *failures) check(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, failure := range f.list {
		t.Error(failure)
	}
}

type transport struct {
	name   string
	server *httptest.Server
	client *http.Client
	expect bool
}

func transports(t *testing.T, handler http.Handler) []transport {
	t.Helper()
	plain := httptest.NewServer(handler)
	t.Cleanup(plain.Close)
	secure := httptest.NewUnstartedServer(handler)
	secure.EnableHTTP2 = true
	secure.StartTLS()
	t.Cleanup(secure.Close)
	waiting := &http.Client{Transport: &http.Transport{ExpectContinueTimeout: 10 * time.Second}}
	t.Cleanup(waiting.CloseIdleConnections)
	return []transport{
		{name: "http1", server: plain, client: plain.Client()},
		{name: "http1-expect-continue", server: plain, client: waiting, expect: true},
		{name: "http2", server: secure, client: secure.Client()},
	}
}

func (tr transport) do(t *testing.T, method, target, contentType, body string, headers map[string]string) {
	t.Helper()
	request, err := http.NewRequest(method, tr.server.URL+target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if tr.expect {
		request.Header.Set("Expect", "100-continue")
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response, err := tr.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("%s: status %d", tr.name, response.StatusCode)
	}
}

func checkProtocol(r *http.Request, f *failures) {
	switch r.Header.Get("X-Transport") {
	case "http2":
		if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.NegotiatedProtocol != "h2" {
			f.add("http2: the request used %s", r.Proto)
		}
	case "http1-expect-continue":
		if r.ProtoMajor != 1 || r.Header.Get("Expect") != "100-continue" {
			f.add("http1-expect-continue: the request used %s with Expect %q", r.Proto, r.Header.Get("Expect"))
		}
	default:
		if r.ProtoMajor != 1 {
			f.add("http1: the request used %s", r.Proto)
		}
	}
}

// source returns the one source of the whole value, or an error.
func source(r *http.Request, p unsafe.Pointer, n int) (constants.Origin, string, string, error) {
	segments := owner.Attribute(r.Context(), p, uintptr(n), nil)
	if len(segments) != 1 || segments[0].Range.Off != 0 || int(segments[0].Range.Len) != n || !segments[0].Known {
		return 0, "", "", fmt.Errorf("segments %+v", segments)
	}
	return segments[0].Source.Origin, segments[0].Source.Name, segments[0].Source.Value, nil
}

func TestBodyReadLabels(t *testing.T) {
	for _, tracking := range []bool{true, false} {
		if !runChild(t, tracking) {
			continue
		}
		mock := mocktracer.Start()
		defer mock.Stop()
		var f failures
		handler := traced(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			name := r.Header.Get("X-Transport")
			checkProtocol(r, &f)
			want := r.Header.Get("X-Body")
			buffer := make([]byte, 16)
			var all []byte
			for {
				n, err := r.Body.Read(buffer)
				if n != 0 {
					p := unsafe.Pointer(&buffer[0]) //nolint:gosec // The buffer stays live through the calls.
					if !tracking {
						if heapranges.Any(p, uintptr(n)) {
							f.add("%s: a body read has a label with taint tracking off", name)
						}
					} else if origin, sourceName, value, problem := source(r, p, n); problem != nil || origin != constants.OriginHttpRequestBody || sourceName != "" || !strings.HasPrefix(want, value) || value == "" {
						f.add("%s: read of %d bytes: origin %v, name %q, value %q: %v", name, n, origin, sourceName, value, problem)
					}
					all = append(all, buffer[:n]...)
				}
				if err != nil {
					if !errors.Is(err, io.EOF) {
						f.add("%s: read: %v", name, err)
					}
					break
				}
			}
			if string(all) != want {
				f.add("%s: body %q, want %q", name, all, want)
			}
			if tracking {
				// The reads of this request reported the first characters of its own body.
				if _, _, value, problem := source(r, unsafe.Pointer(&buffer[0]), 1); problem == nil && value != want { //nolint:gosec // The buffer stays live through the call.
					f.add("%s: body source value %q, want %q", name, value, want)
				}
			}
		}))
		for i, tr := range transports(t, handler) {
			body := fmt.Sprintf("body-%d-%s", i, strings.Repeat("payload-", 8))
			tr.do(t, http.MethodPost, "/", "text/plain", body, map[string]string{"X-Transport": tr.name, "X-Body": body})
		}
		f.check(t)
	}
}

func TestAccessorsSetSpecificOrigins(t *testing.T) {
	for _, tracking := range []bool{true, false} {
		if !runChild(t, tracking) {
			continue
		}
		mock := mocktracer.Start()
		defer mock.Stop()
		var f failures
		if tracking {
			// Before the first request, there is no owner table: the entry points of the hooks do nothing.
			early := []byte("early-value")
			p := unsafe.Pointer(&early[0]) //nolint:gosec // The value stays live through the calls.
			owner.LabelBody(p, p, uintptr(len(early)))
			owner.Relabel(context.Background(), p, uintptr(len(early)), constants.OriginHttpRequestParameter, "key")
			if heapranges.Any(p, uintptr(len(early))) {
				f.add("a hook entry point labelled a value before the first request")
			}
		}
		mux := http.NewServeMux()
		mux.HandleFunc("POST /users/{id}", func(_ http.ResponseWriter, r *http.Request) {
			name := r.Header.Get("X-Transport")
			checkProtocol(r, &f)
			cookie, err := r.Cookie("sid")
			if err != nil {
				f.add("%s: cookie: %v", name, err)
				return
			}
			// A value of 1 byte is shorter than a source value: the accessor returns it with no other effect.
			if short := r.URL.Query().Get("s"); short != "1" {
				f.add("%s: URL.Query().Get returned %q for the 1-byte value", name, short)
			}
			// Cookies gives every cookie its origin: it runs after the accessors that return one cookie.
			var all, named string
			for _, c := range r.CookiesNamed("named") {
				named = c.Value
			}
			for _, c := range r.Cookies() {
				if c.Name == "all" {
					all = c.Value
				}
			}
			for _, tc := range []struct {
				accessor, value string
				origin          constants.Origin
				name, want      string
			}{
				{"URL.Query().Get", r.URL.Query().Get("id"), constants.OriginHttpRequestParameter, "id", "query-id"},
				{"FormValue", r.FormValue("name"), constants.OriginHttpRequestParameter, "name", "query-name"},
				{"PostFormValue", r.PostFormValue("field"), constants.OriginHttpRequestParameter, "field", "body-field"},
				{"Cookie", cookie.Value, constants.OriginHttpRequestCookieValue, "sid", "cookie-sid"},
				{"Cookies", all, constants.OriginHttpRequestCookieValue, "all", "cookie-all"},
				{"CookiesNamed", named, constants.OriginHttpRequestCookieValue, "named", "cookie-named"},
				{"PathValue", r.PathValue("id"), constants.OriginHttpRequestPathParameter, "id", "path-id"},
				// A value that no accessor returned keeps its coarse origin.
				{"Header.Get", r.Header.Get("X-Plain"), constants.OriginHttpRequestHeader, "X-Plain", "header-plain"},
			} {
				if tc.value != tc.want {
					f.add("%s: %s returned %q, want %q", name, tc.accessor, tc.value, tc.want)
					continue
				}
				p := unsafe.Pointer(unsafe.StringData(tc.value)) //nolint:gosec // The string stays live through the calls.
				if !tracking {
					if heapranges.Any(p, uintptr(len(tc.value))) {
						f.add("%s: %s returned a labelled value with taint tracking off", name, tc.accessor)
					}
					continue
				}
				origin, sourceName, value, problem := source(r, p, len(tc.value))
				if problem != nil || origin != tc.origin || sourceName != tc.name || value != tc.want {
					f.add("%s: %s: origin %v, name %q, value %q: %v", name, tc.accessor, origin, sourceName, value, problem)
				}
			}
			// A value that the application built is not request data.
			built := map[string][]string{"id": {strings.Clone("built-value")}}
			if value := http.Header(built).Get("id"); heapranges.Any(unsafe.Pointer(unsafe.StringData(value)), uintptr(len(value))) { //nolint:gosec // The string stays live through the call.
				f.add("%s: a value of the application has a label", name)
			}
		})
		for _, tr := range transports(t, traced(mux)) {
			tr.do(t, http.MethodPost, "/users/path-id?id=query-id&name=query-name&s=1", "application/x-www-form-urlencoded", "field=body-field&other=x",
				map[string]string{"X-Transport": tr.name, "X-Plain": "header-plain", "Cookie": "sid=cookie-sid; all=cookie-all; named=cookie-named"})
		}
		f.check(t)
	}
}

// countingContext counts the calls of its Value method.
type countingContext struct {
	context.Context
	calls *atomic.Int64
}

func (c countingContext) Value(key any) any {
	c.calls.Add(1)
	return c.Context.Value(key)
}

// TestAccessorsOnCleanValuesLookUpTheOwnerOnce checks the cost of an accessor for a value that has no label:
// with taint tracking on, 1 lookup in the request context for each value, to count the source execution for
// the request owner; with taint tracking off, no call into the context of the application.
func TestAccessorsOnCleanValuesLookUpTheOwnerOnce(t *testing.T) {
	for _, tracking := range []bool{true, false} {
		if !runChild(t, tracking) {
			continue
		}
		mock := mocktracer.Start()
		defer mock.Stop()
		var f failures
		server := httptest.NewServer(traced(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			// The hooks run application code only after the first request made the owner table.
			live := r.Header.Get("X-Plain")
			if tracking && !owner.IsTainted(r.Context(), unsafe.Pointer(unsafe.StringData(live)), uintptr(len(live))) { //nolint:gosec // The string stays live through the call.
				f.add("the header of the live request has no label")
				return
			}
			// A request that the application built: its values are on the heap, and they are not request data.
			clean, err := http.NewRequest(http.MethodPost, strings.Clone("http://localhost/?name=query-name"), strings.NewReader(strings.Clone("field=body-field")))
			if err != nil {
				f.add("cannot build the request: %v", err)
				return
			}
			clean.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			clean.Header.Set("Cookie", strings.Clone("sid=cookie-sid; all=cookie-all; named=cookie-named"))
			clean.SetPathValue("id", strings.Clone("path-id"))
			if err := clean.ParseForm(); err != nil {
				f.add("cannot parse the form: %v", err)
				return
			}
			var calls atomic.Int64
			clean = clean.WithContext(countingContext{Context: r.Context(), calls: &calls})
			cookieValue := func(cookies []*http.Cookie, name string) string {
				for _, c := range cookies {
					if c.Name == name {
						return c.Value
					}
				}
				return ""
			}
			for _, tc := range []struct {
				accessor string
				get      func() string
				want     string
				// values is the number of values that the accessor gives to the application.
				values int64
			}{
				{"PathValue", func() string { return clean.PathValue("id") }, "path-id", 1},
				{"FormValue", func() string { return clean.FormValue("name") }, "query-name", 1},
				{"PostFormValue", func() string { return clean.PostFormValue("field") }, "body-field", 1},
				{"Cookie", func() string {
					c, err := clean.Cookie("sid")
					if err != nil {
						return ""
					}
					return c.Value
				}, "cookie-sid", 1},
				{"Cookies", func() string { return cookieValue(clean.Cookies(), "all") }, "cookie-all", 3},
				{"CookiesNamed", func() string { return cookieValue(clean.CookiesNamed("named"), "named") }, "cookie-named", 1},
			} {
				calls.Store(0)
				value := tc.get()
				want := tc.values
				if !tracking {
					want = 0
				}
				if got := calls.Load(); got != want {
					f.add("%s called the Value method of the request context %d times for a clean value, want %d", tc.accessor, got, want)
				}
				if value != tc.want {
					f.add("%s returned %q, want %q", tc.accessor, value, tc.want)
				}
				if heapranges.Any(unsafe.Pointer(unsafe.StringData(value)), uintptr(len(value))) { //nolint:gosec // The string stays live through the call.
					f.add("%s returned a labelled value for a request of the application", tc.accessor)
				}
			}
		})))
		defer server.Close()
		request, err := http.NewRequest(http.MethodGet, server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("X-Plain", "header-plain")
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		f.check(t)
	}
}

// childCoverage returns the argument that makes a child process of the test binary write its coverage data
// where the coverage run of CI collects it.
func childCoverage() []string {
	dir := os.Getenv("DD_IAST_TEST_GOCOVERDIR")
	if dir == "" {
		if coverage := flag.Lookup("test.gocoverdir"); coverage != nil {
			dir = coverage.Value.String()
		}
	}
	if dir == "" {
		return nil
	}
	return []string{"-test.gocoverdir=" + dir}
}
