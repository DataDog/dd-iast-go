// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner/internal/knobs"
)

func readRequest(t testing.TB, raw string) *http.Request {
	t.Helper()
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func stringStart(s string) unsafe.Pointer {
	return unsafe.Pointer(unsafe.StringData(s)) //nolint:gosec // The test compares the address only.
}

func executedSources() map[constants.Origin]uint64 {
	counts := make(map[constants.Origin]uint64)
	for origin, counter := range telemetry.ExecutedSource.Each {
		counts[origin] = counter.Load()
	}
	return counts
}

func TestRequestLabelsWithFakeBackend(t *testing.T) {
	f := fake()
	table := newTable(1, f.backend())
	owner := table.start(1)
	r := readRequest(t, "GET /users/a%2Fb?id=77 HTTP/1.1\r\nHost: example.test\r\nX-Id: abc\r\nCookie: sid=s1\r\nX-One: 1\r\n\r\n")
	before := executedSources()
	table.labelRequest(owner, r)

	calls := f.recorded()
	want := []struct {
		value  string
		origin constants.Origin
		name   string
	}{
		{r.RequestURI, constants.OriginHttpRequestUri, ""},
		{r.URL.Path, constants.OriginHttpRequestPath, ""},
		{r.URL.RawPath, constants.OriginHttpRequestPath, ""},
		{r.URL.RawQuery, constants.OriginHttpRequestQuery, ""},
	}
	if r.URL.Path != "/users/a/b" || r.URL.RawPath != "/users/a%2Fb" || r.URL.RawQuery != "id=77" {
		t.Fatalf("unexpected request: %+v", r.URL)
	}
	// net/http moves the Host header to Request.Host, and the 1-byte header value has no label.
	if len(calls) != 6 {
		t.Fatalf("%d labels, want 6: %+v", len(calls), calls)
	}
	s := &table.slots[0]
	for i, w := range want {
		source, _ := s.source(uint8(i))
		if calls[i].clear || calls[i].p != stringStart(w.value) || calls[i].n != uintptr(len(w.value)) || calls[i].kind != heapranges.Immutable ||
			calls[i].origin != heapranges.Origin(uint64(owner)|uint64(i)<<46) || source.Origin != w.origin || source.Name != w.name || source.Value != w.value {
			t.Fatalf("label %d = %+v with source %+v, want %+v", i, calls[i], source, w)
		}
	}
	headers := map[string]string{"X-Id": "abc", "Cookie": "sid=s1"}
	for i := 4; i < 6; i++ {
		source, _ := s.source(uint8(i))
		value, ok := headers[source.Name]
		if !ok || source.Origin != constants.OriginHttpRequestHeader || source.Value != value || calls[i].p != stringStart(r.Header.Get(source.Name)) {
			t.Fatalf("header source %d = %+v", i, source)
		}
		delete(headers, source.Name)
	}
	after := executedSources()
	for origin, count := range map[constants.Origin]uint64{
		constants.OriginHttpRequestUri: 1, constants.OriginHttpRequestPath: 1, constants.OriginHttpRequestQuery: 1, constants.OriginHttpRequestHeader: 1,
	} {
		if after[origin]-before[origin] != count {
			t.Errorf("executed sources of %v = %d, want %d", origin, after[origin]-before[origin], count)
		}
	}
	table.finish(1)

	owner = table.start(2)
	var raw strings.Builder
	raw.WriteString("GET / HTTP/1.1\r\nHost: example.test\r\n")
	for i := range 100 {
		fmt.Fprintf(&raw, "X-Header-%d: value-%d\r\n", i, i)
	}
	raw.WriteString("\r\n")
	before = executedSources()
	table.labelRequest(owner, readRequest(t, raw.String()))
	if table.slots[0].recordCount != maxHeaderValues {
		t.Fatalf("%d records for 100 header values, want %d", table.slots[0].recordCount, maxHeaderValues)
	}
	// The count is 1 for each origin that has a value: it does not follow the number of labels.
	after = executedSources()
	for origin, count := range after {
		want := map[constants.Origin]uint64{constants.OriginHttpRequestUri: 1, constants.OriginHttpRequestPath: 1, constants.OriginHttpRequestHeader: 1}[origin]
		if count-before[origin] != want {
			t.Errorf("100 header values and no query string: executed sources of %v = %d, want %d", origin, count-before[origin], want)
		}
	}
	table.finish(2)

	// Values that are too short or too long for a label are counted, and an origin with no value is not.
	owner = table.start(3)
	before = executedSources()
	table.labelRequest(owner, &http.Request{
		RequestURI: strings.Repeat("u", maxSourceValue+1),
		URL:        &url.URL{RawPath: "/", RawQuery: "q"},
		Header:     http.Header{"Empty": {""}, "Short": {"s"}},
		Body:       http.NoBody,
	})
	table.labelRequest(owner, &http.Request{URL: &url.URL{}, Header: http.Header{"Empty": {"", ""}}, Body: http.NoBody})
	table.labelRequest(owner, &http.Request{Body: http.NoBody})
	after = executedSources()
	for origin, count := range after {
		want := map[constants.Origin]uint64{constants.OriginHttpRequestUri: 1, constants.OriginHttpRequestPath: 1, constants.OriginHttpRequestQuery: 1, constants.OriginHttpRequestHeader: 1}[origin]
		if count-before[origin] != want {
			t.Errorf("values with no label: executed sources of %v = %d, want %d", origin, count-before[origin], want)
		}
	}
	if table.slots[0].recordCount != 0 {
		t.Fatalf("%d records for values that get no label", table.slots[0].recordCount)
	}
	table.finish(3)
}

func TestRequestLabelBounds(t *testing.T) {
	f := fake()
	table := newTable(1, f.backend())
	owner := table.start(1)
	r := &http.Request{
		RequestURI: strings.Repeat("u", 65536),
		URL:        &url.URL{Path: strings.Repeat("p", 65537), RawPath: "r", RawQuery: "qq"},
		Header: http.Header{
			"Fits":  {strings.Repeat("h", 8192)},
			"Large": {strings.Repeat("l", 8193)},
			"Short": {"s"},
			"Two":   {"tt"},
		},
		Body: http.NoBody,
	}
	table.labelRequest(owner, r)
	labelled := make(map[uintptr]bool)
	for _, call := range f.recorded() {
		labelled[call.n] = true
	}
	if len(labelled) != 3 || !labelled[65536] || !labelled[8192] || !labelled[2] {
		t.Fatalf("labelled lengths = %v, want 65536, 8192 and 2", labelled)
	}
	if table.slots[0].recordCount != 4 {
		t.Fatalf("%d records, want 4", table.slots[0].recordCount)
	}
	table.finish(1)
}

type otherBody struct{ io.Reader }

func (otherBody) Close() error { return nil }

func TestBodyRegistration(t *testing.T) {
	f := fake()
	table := newTable(2, f.backend())
	owner := table.start(1)
	s := &table.slots[0]

	for _, body := range []io.ReadCloser{nil, http.NoBody, otherBody{strings.NewReader("x")}, &otherBody{strings.NewReader("x")}, http.MaxBytesReader(nil, http.NoBody, 1)} {
		table.registerBody(owner, body)
		if s.bodyAddr.Load() != 0 {
			t.Fatalf("%T was registered", body)
		}
	}

	r := readRequest(t, "POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\n\r\nbody")
	if name := reflect.TypeOf(r.Body).String(); name != "*http.body" {
		t.Fatalf("body type = %s", name)
	}
	receiver := reflect.ValueOf(r.Body).UnsafePointer()
	s.mu.Lock()
	busy := telemetry.TaintDropped[telemetry.OwnerBusy].Load()
	table.registerBody(owner, r.Body)
	s.mu.Unlock()
	if s.bodyAddr.Load() != 0 || telemetry.TaintDropped[telemetry.OwnerBusy].Load()-busy != 1 {
		t.Fatal("a busy slot registered the body, or did not count it")
	}
	table.registerBody(owner, r.Body)
	s.mu.Lock()
	registered := s.bodyWeak.Value()
	s.mu.Unlock()
	if s.bodyAddr.Load() != uintptr(receiver) || registered != (*byte)(receiver) {
		t.Fatal("the HTTP/1 body was not registered")
	}

	// Another object at the registered address does not match: the weak pointer still refers to the first body.
	other := readRequest(t, "POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\n\r\nbody")
	otherReceiver := reflect.ValueOf(other.Body).UnsafePointer()
	s.bodyAddr.Store(uintptr(otherReceiver))
	buffer := make([]byte, 8)
	table.labelBody(otherReceiver, unsafe.Pointer(&buffer[0]), 4) //nolint:gosec // The test keeps the buffer live.
	if len(f.recorded()) != 0 {
		t.Fatal("a body that the weak pointer does not refer to was labelled")
	}
	runtime.KeepAlive(r)
	table.finish(1)
	s.mu.Lock()
	registered, record := s.bodyWeak.Value(), s.bodyRecord
	s.mu.Unlock()
	if s.bodyAddr.Load() != 0 || registered != nil || record != 0 {
		t.Fatal("the registration outlived its owner")
	}

	// The servers give the body types of the HTTP/1 Expect: 100-continue path and of the HTTP/2 receiver.
	var got []string
	handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		elem := reflect.TypeOf(r.Body).Elem()
		receiver := bodyReceiver(r.Body)
		inner := receiver != nil && receiver != reflect.ValueOf(r.Body).UnsafePointer()
		got = append(got, fmt.Sprintf("%s.%s registered=%t inner=%t", elem.PkgPath(), elem.Name(), receiver != nil, inner))
		_, _ = io.Copy(io.Discard, r.Body)
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	conn, err := net.Dial("tcp", plain.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("POST / HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatal(err)
	}
	secure := httptest.NewUnstartedServer(handler)
	secure.EnableHTTP2 = true
	secure.StartTLS()
	defer secure.Close()
	response, err := secure.Client().Post(secure.URL, "text/plain", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.ProtoMajor != 2 {
		t.Fatalf("protocol = %s", response.Proto)
	}
	http2 := "net/http.http2requestBody registered=true inner=false"
	if !strings.HasPrefix(runtime.Version(), "go1.26") {
		http2 = "net/http/internal/http2.requestBody registered=true inner=false"
	}
	if want := []string{"net/http.expectContinueReader registered=true inner=true", http2}; !reflect.DeepEqual(got, want) {
		t.Fatalf("server bodies = %q, want %q", got, want)
	}

	// With a layout that is not the expected one, the wrapped body is not registered.
	previous := continueLayout.Swap(0)
	knobs.BrokenBodyLayout = func() bool { return true }
	t.Cleanup(func() { knobs.BrokenBodyLayout = nil; continueLayout.Store(previous) })
	handler = func(_ http.ResponseWriter, r *http.Request) {
		got = append(got, fmt.Sprint(bodyReceiver(r.Body) == nil, bodyReceiver(r.Body) == nil))
		_, _ = io.Copy(io.Discard, r.Body)
	}
	broken := httptest.NewServer(handler)
	defer broken.Close()
	conn2, err := net.Dial("tcp", broken.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn2.Close() }()
	if _, err := conn2.Write([]byte("POST / HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(conn2); err != nil {
		t.Fatal(err)
	}
	if got[len(got)-1] != "true true" || continueLayout.Load() != badContinueLayout {
		t.Fatalf("a body with an unexpected layout was registered: %q", got[len(got)-1])
	}
	if _, ok := findContinueLayout(reflect.TypeOf(struct{ readCloser io.Reader }{})); ok {
		t.Fatal("a field of another type passed the layout check")
	}
	if _, ok := findContinueLayout(reflect.TypeOf(0)); ok {
		t.Fatal("a type that is not a struct passed the layout check")
	}
}
