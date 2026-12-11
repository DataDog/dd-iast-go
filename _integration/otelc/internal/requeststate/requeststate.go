// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package requeststate serves requests and writes a transcript of what the application sees in them. The
// transcript has no address and no port, so the transcript of a woven build must be equal, byte for byte, to
// the transcript of a build with no instrumentation tool.
package requeststate

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
)

// Scenarios are the names that Run accepts.
var Scenarios = []string{"state", "reparse", "wrappers", "race-control"}

// TaintedDiagnostic is the line that a scenario writes when the request data that it used has taint.
const TaintedDiagnostic = "requeststate: tainted"

type transcript struct {
	mu sync.Mutex
	// +checklocks:mu
	lines []string
	// +checklocks:mu
	tainted bool
}

func (t *transcript) add(format string, args ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lines = append(t.lines, fmt.Sprintf(format, args...))
}

// observe records whether the value has taint. It does not change the transcript.
func (t *transcript) observe(value string) {
	if value == "" || !heapranges.Enabled() || !heapranges.Any(unsafe.Pointer(unsafe.StringData(value)), uintptr(len(value))) { //nolint:gosec // The string stays live through the call.
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tainted = true
}

func identity(equal bool) string {
	if equal {
		return "same"
	}
	return "new"
}

func mapIdentity(m any) uintptr { return reflect.ValueOf(m).Pointer() }

func valuesIdentity(values []string) *string { return unsafe.SliceData(values) } //nolint:gosec // The pointer is only an identity.

func textIdentity(value string) *byte { return unsafe.StringData(value) } //nolint:gosec // The pointer is only an identity.

func (t *transcript) entries(name string, m map[string][]string) {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if m == nil {
		t.add("%s: nil", name)
	}
	for _, key := range keys {
		t.add("%s[%q] = %q", name, key, m[key])
	}
}

type exchange struct {
	name string
	// proto is the protocol that the exchange must use.
	proto   string
	server  *httptest.Server
	client  *http.Client
	headers map[string]string
}

// Run runs the scenario against a server for HTTP/1 and a server for HTTP/2 with TLS. It writes the transcript
// to out, and one line to diagnostic when the request data had taint.
func Run(scenario string, out, diagnostic io.Writer) error {
	if !slices.Contains(Scenarios, scenario) {
		return fmt.Errorf("unknown scenario %q", scenario)
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	t := &transcript{}
	plain := httptest.NewServer(handler(scenario, t))
	defer plain.Close()
	secure := httptest.NewUnstartedServer(handler(scenario, t))
	secure.EnableHTTP2 = true
	secure.StartTLS()
	defer secure.Close()
	waiting := &http.Client{Transport: &http.Transport{ExpectContinueTimeout: 10 * time.Second}}
	defer waiting.CloseIdleConnections()
	exchanges := []exchange{
		{name: "http1", proto: "HTTP/1.1", server: plain, client: plain.Client()},
		{name: "http2", proto: "HTTP/2.0", server: secure, client: secure.Client()},
	}
	if scenario == "wrappers" {
		exchanges = append(exchanges, exchange{name: "http1-expect-continue", proto: "HTTP/1.1", server: plain, client: waiting, headers: map[string]string{"Expect": "100-continue"}})
	}
	for _, e := range exchanges {
		t.add("== %s over %s", scenario, e.name)
		var err error
		switch scenario {
		case "state", "reparse", "race-control":
			err = e.post("/"+scenario+"/path-id?q=query-value&empty=", "application/x-www-form-urlencoded", "field=body-value&q=body-query")
		case "wrappers":
			if err = e.post("/wrappers/body/path-id?q=query-value", "text/plain", strings.Repeat("body-of-the-request-", 10)); err == nil {
				err = e.post("/wrappers/accessors/path-id?q=query-value&q=second", "application/x-www-form-urlencoded", "field=body-value&q=body-query")
			}
		}
		if err != nil {
			return err
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tainted {
		if _, err := fmt.Fprintln(diagnostic, TaintedDiagnostic); err != nil {
			return err
		}
	}
	_, err := io.WriteString(out, strings.Join(t.lines, "\n")+"\n")
	return err
}

func (e exchange) post(target, contentType, body string) error {
	request, err := http.NewRequest(http.MethodPost, e.server.URL+target, strings.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("X-A", "held-value")
	request.Header.Set("Cookie", "sid=cookie-value; other=second-cookie")
	for key, value := range e.headers {
		request.Header.Set(key, value)
	}
	response, err := e.client.Do(request)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: status %d", target, response.StatusCode)
	}
	if response.Proto != e.proto {
		return fmt.Errorf("%s over %s: the response used %s, want %s", target, e.name, response.Proto, e.proto)
	}
	return nil
}

// handler returns the handler of the scenario. A middleware of the application runs before the traced handler,
// as a caller that keeps references to the request.
func handler(scenario string, t *transcript) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /state/{id}", func(_ http.ResponseWriter, r *http.Request) { state(t, r) })
	mux.HandleFunc("POST /reparse/{id}", func(_ http.ResponseWriter, r *http.Request) { reparse(t, r) })
	mux.HandleFunc("POST /race-control/{id}", func(_ http.ResponseWriter, r *http.Request) { raceControl(t, r) })
	mux.HandleFunc("POST /wrappers/body/{id}", func(_ http.ResponseWriter, r *http.Request) { bodyWrappers(t, r) })
	mux.HandleFunc("POST /wrappers/accessors/{id}", func(_ http.ResponseWriter, r *http.Request) { accessorWrappers(t, r) })
	traced := httptrace.WrapHandler(mux, "requeststate", scenario)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header, values, target := r.Header, r.Header["X-A"], r.URL
		var value *byte
		if len(values) != 0 {
			value = textIdentity(values[0])
		}
		traced.ServeHTTP(w, r)
		if scenario != "state" {
			return
		}
		t.add("caller: header map %s, X-A list %s, X-A value %s, URL %s",
			identity(mapIdentity(r.Header) == mapIdentity(header)), identity(valuesIdentity(r.Header["X-A"]) == valuesIdentity(values)),
			identity(len(r.Header["X-A"]) != 0 && textIdentity(r.Header["X-A"][0]) == value), identity(r.URL == target))
		t.add("caller: held X-A list %q, X-Handler in the held map %q", values, header.Get("X-Handler"))
		t.add("caller: URL path %q, raw path %q, raw query %q, request URI %q", r.URL.Path, r.URL.RawPath, r.URL.RawQuery, r.RequestURI)
		t.add("caller: form %s, post form %s, multipart form %s", nilness(r.Form == nil), nilness(r.PostForm == nil), nilness(r.MultipartForm == nil))
		t.entries("caller: header", r.Header)
	})
}

func nilness(isNil bool) string {
	if isNil {
		return "nil"
	}
	return "set"
}

// accessors calls each accessor of request data, with a key that exists and a key that does not, and writes
// what it returns.
func accessors(t *transcript, r *http.Request) {
	query := r.URL.Query()
	t.observe(query.Get("q"))
	t.add("URL.Query().Get: %q, %q, %q", query.Get("q"), query.Get("empty"), query.Get("missing"))
	t.add("FormValue: %q, %q", r.FormValue("q"), r.FormValue("missing"))
	t.add("PostFormValue: %q, %q", r.PostFormValue("field"), r.PostFormValue("missing"))
	cookie, err := r.Cookie("sid")
	t.add("Cookie: %v, %v", cookie, err)
	cookie, err = r.Cookie("missing")
	t.add("Cookie of no cookie: %v, %v", cookie, err)
	t.add("Cookies: %v", r.Cookies())
	t.add("CookiesNamed: %v, %v", r.CookiesNamed("other"), r.CookiesNamed("missing"))
	t.add("PathValue: %q, %q", r.PathValue("id"), r.PathValue("missing"))
}

func state(t *transcript, r *http.Request) {
	err := r.ParseForm()
	form, postForm := r.Form, r.PostForm
	formValues, postValues := r.Form["q"], r.PostForm["field"]
	t.add("handler: first ParseForm: %v", err)
	accessors(t, r)
	t.add("handler: second ParseForm: %v", r.ParseForm())
	t.add("handler: ParseMultipartForm: %v", r.ParseMultipartForm(1<<20)) //nolint:gosec // The program sends this small request to itself.
	body, err := io.ReadAll(r.Body)
	t.add("handler: io.ReadAll of the body after the parse: %q, %v", body, err)
	t.add("handler: form map %s, form list %s, post form map %s, post form list %s, multipart form %s",
		identity(mapIdentity(r.Form) == mapIdentity(form)), identity(valuesIdentity(r.Form["q"]) == valuesIdentity(formValues)),
		identity(mapIdentity(r.PostForm) == mapIdentity(postForm)), identity(valuesIdentity(r.PostForm["field"]) == valuesIdentity(postValues)),
		nilness(r.MultipartForm == nil))
	t.entries("handler: form", r.Form)
	t.entries("handler: post form", r.PostForm)
	r.Header.Set("X-Handler", "1")
}

func reparse(t *transcript, r *http.Request) {
	t.add("first ParseForm: %v", r.ParseForm())
	form, values := r.Form, r.Form["q"]
	const goroutines, calls = 8, 100
	results := make([]string, goroutines)
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			different := 0
			for range calls {
				multipart := r.ParseMultipartForm(1 << 20) //nolint:gosec // The program sends this small request to itself.
				result := fmt.Sprintf("ParseForm %v, ParseMultipartForm %v, FormValue %q, PostFormValue %q, form %q",
					r.ParseForm(), multipart, r.FormValue("q"), r.PostFormValue("field"), r.Form["q"])
				if results[g] == "" {
					results[g] = result
				} else if results[g] != result {
					different++
				}
			}
			results[g] += fmt.Sprintf(", %d different results", different)
		}()
	}
	wg.Wait()
	for g, result := range results {
		t.add("goroutine %d: %s", g, result)
	}
	t.observe(r.FormValue("q"))
	t.add("form map %s, form list %s", identity(mapIdentity(r.Form) == mapIdentity(form)), identity(valuesIdentity(r.Form["q"]) == valuesIdentity(values)))
}

// raceControl parses the form for the first time in 2 goroutines with no synchronization, which is a data race
// in net/http itself. It proves that the race detector is on. The second goroutine starts later, so that the 2
// goroutines do not write the form map at the same instant.
func raceControl(t *transcript, r *http.Request) {
	var wg sync.WaitGroup
	for g := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(g) * 100 * time.Millisecond)
			_ = r.ParseForm()
		}()
	}
	wg.Wait()
	t.add("the form has %d keys", len(r.Form))
}

// scripted is a reader that writes the size of each buffer that it gets, and that can panic.
type scripted struct {
	remaining int
	panicAt   int
	sizes     []int
}

func (s *scripted) Read(p []byte) (int, error) {
	s.sizes = append(s.sizes, len(p))
	if len(s.sizes) == s.panicAt {
		panic("third read")
	}
	if s.remaining == 0 {
		return 0, io.EOF
	}
	n := min(len(p), s.remaining)
	for i := range n {
		p[i] = 'x'
	}
	s.remaining -= n
	return n, nil
}

func readAll(r io.Reader) (result []byte, err error, panicked any) { //nolint:staticcheck // The error is not the last result: the panic value comes after it.
	defer func() { panicked = recover() }()
	result, err = io.ReadAll(r)
	return result, err, nil
}

func bodyWrappers(t *transcript, r *http.Request) {
	for _, reader := range []*scripted{{remaining: 3000}, {remaining: 3000, panicAt: 3}} {
		result, err, panicked := readAll(reader)
		t.add("io.ReadAll of a reader: %d bytes, error %v, panic %v, buffer sizes %v", len(result), err, panicked, reader.sizes)
	}
	// io.ReadFull makes the size of each read independent of the network.
	buffer := make([]byte, 16)
	for {
		n, err := io.ReadFull(r.Body, buffer)
		t.observe(string(buffer[:n]))
		t.add("body read: %q, %v", buffer[:n], err)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.add("body read failed")
			}
			break
		}
	}
	n, err := r.Body.Read(buffer)
	t.add("body read after the end: %d, %v", n, err)
}

func accessorWrappers(t *transcript, r *http.Request) {
	accessors(t, r)
	body, err := io.ReadAll(r.Body)
	t.add("io.ReadAll of the body after the accessors: %q, %v", body, err)
}
