// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

// pooledExchange is the state of 2 requests that use one carrier: request A, then request B while A waits.
type pooledExchange struct {
	// released is closed when A gave the carrier back, and finished when the handler of B ended.
	released, finished chan struct{}
	// finish closes finished one time: the handler of B, or the test when it ends before B.
	finish sync.Once
	// first and second are the arrays that held the body of A and the bytes of B.
	first, second *byte
}

// cleanCarrierContent has the length of the bodies of the test.
const cleanCarrierContent = "token=clean-0000"

func TestPooledReadAllBodyAcrossRequests(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_DEDUPLICATION_ENABLED=false")
		return
	}
	db := sourcesDB(t)
	var failed problems
	var exchanges sync.Map
	// Each pool has one carrier: request B always gets the carrier that request A used.
	// The buffer has its capacity from the start, as a buffer of a pool that was used before. A buffer that
	// grows moves its bytes with a copy that has no hook, and they lose their taint.
	buffers := make(chan *bytes.Buffer, 1)
	buffers <- bytes.NewBuffer(make([]byte, 0, 4096))
	slices := make(chan []byte, 1)
	slices <- make([]byte, len(cleanCarrierContent))
	handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		name, role := r.Header.Get("X-Case"), r.Header.Get("X-Role")
		tagCase(r, name+"/"+role)
		value, _ := exchanges.Load(name)
		exchange, _ := value.(*pooledExchange)
		if exchange == nil {
			failed.add("%s: unknown case", name)
			return
		}
		clean := role == "b" && strings.Contains(name, "/clean")
		var content []byte
		var giveBack func()
		if strings.Contains(name, "/buffer/") {
			buffer := <-buffers
			giveBack = func() { buffers <- buffer }
			buffer.Reset()
			if clean {
				buffer.WriteString(cleanCarrierContent)
			} else if _, err := buffer.ReadFrom(r.Body); err != nil {
				failed.add("%s: %s: %v", name, role, err)
			}
			content = buffer.Bytes()
		} else {
			content = <-slices
			giveBack = func() { slices <- content }
			if clean {
				copy(content, cleanCarrierContent)
			} else if _, err := io.ReadFull(r.Body, content); err != nil {
				failed.add("%s: %s: %v", name, role, err)
			}
		}
		runQuery(r.Context(), db, string(content))
		if role == "b" {
			exchange.second = unsafe.SliceData(content) //nolint:gosec // The pointer is only an identity.
			giveBack()
			exchange.finish.Do(func() { close(exchange.finished) })
			return
		}
		exchange.first = unsafe.SliceData(content) //nolint:gosec // The pointer is only an identity.
		giveBack()
		close(exchange.released)
		select {
		case <-exchange.finished:
		case <-time.After(30 * time.Second):
			failed.add("%s: request B did not end", name)
		}
		runQuery(r.Context(), db, r.URL.Query().Get("id"))
	})

	a := startAgent(t, true)
	type pooledCase struct {
		name, first, second string
		clean               bool
	}
	var cases []pooledCase
	for _, tr := range transports(t, handler) {
		for _, carrier := range []string{"buffer", "slice"} {
			for _, mode := range []struct{ name, first, second string }{
				{"distinct", "token=alpha-qrst", "token=bravo-wxyz"},
				{"partly-equal", "token=alpha-qrst", "token=alpha-wxyz"},
				{"clean", "token=alpha-qrst", "token=bravo-wxyz"},
			} {
				c := pooledCase{name: tr.name + "/" + carrier + "/" + mode.name, first: mode.first, second: mode.second, clean: mode.name == "clean"}
				exchange := &pooledExchange{released: make(chan struct{}), finished: make(chan struct{})}
				exchanges.Store(c.name, exchange)
				// A test that fails before request B ends must not keep the handler of A, and the server, open.
				t.Cleanup(func() { exchange.finish.Do(func() { close(exchange.finished) }) })
				post := func(role, body string) request {
					return request{method: http.MethodPost, target: "/?id=parameter-of-" + role, contentType: "text/plain", body: strings.NewReader(body),
						headers: map[string]string{"X-Case": c.name, "X-Role": role}}
				}
				done := make(chan error, 1)
				go func() {
					_, err := tr.send(post("a", c.first))
					done <- err
				}()
				select {
				case <-exchange.released:
				case err := <-done:
					t.Fatalf("%s: request A ended before it gave the carrier back: %v", c.name, err)
				case <-time.After(30 * time.Second):
					t.Fatalf("%s: request A did not give the carrier back", c.name)
				}
				tr.do(t, post("b", c.second))
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if exchange.first == nil || exchange.first != exchange.second {
					t.Errorf("%s: request B did not get the array that held the body of request A", c.name)
				}
				cases = append(cases, c)
			}
		}
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	fromBody := func(body string) taintedPart {
		return taintedPart{value: body, origin: constants.OriginHttpRequestBody, source: body}
	}
	for _, c := range cases {
		first, second := spanOf(t, sent, c.name+"/a"), spanOf(t, sent, c.name+"/b")
		// The marker is the part of the body that only one of the 2 requests has. It has no digit and no
		// letter from a to f: a span also has random identifiers in decimal and in hexadecimal text.
		firstMarker, secondMarker := c.first[len(c.first)-4:], c.second[len(c.second)-4:]
		if bytes.Contains(first.raw, []byte(secondMarker)) || bytes.Contains(second.raw, []byte(firstMarker)) {
			t.Errorf("%s: a span has data of the other request", c.name)
		}

		event, _ := first.event(t)
		wantSources := []model.Source{
			{Origin: constants.OriginHttpRequestBody, Value: c.first},
			{Origin: constants.OriginHttpRequestParameter, Name: "id", Value: "parameter-of-a"},
		}
		if len(event.Sources) != 2 || event.Sources[0] != wantSources[0] || event.Sources[1] != wantSources[1] {
			t.Errorf("%s: sources of request A %+v, want %+v", c.name, event.Sources, wantSources)
		}
		findings := findingsOf(event, constants.VulnerabilityTypeSqlInjection)
		if len(findings) != 2 {
			t.Errorf("%s: request A has %d findings, want 2", c.name, len(findings))
			continue
		}
		if text, parts := evidenceOf(event, findings[0]); text != queryPrefix+c.first+querySuffix || len(parts) != 1 || parts[0] != fromBody(c.first) {
			t.Errorf("%s: first finding of request A: %q with %+v", c.name, text, parts)
		}
		want := taintedPart{value: "parameter-of-a", origin: constants.OriginHttpRequestParameter, name: "id", source: "parameter-of-a"}
		if text, parts := evidenceOf(event, findings[1]); text != queryPrefix+"parameter-of-a"+querySuffix || len(parts) != 1 || parts[0] != want {
			t.Errorf("%s: second finding of request A: %q with %+v", c.name, text, parts)
		}

		if c.clean {
			checkNoFinding(t, c.name+"/b", second, constants.VulnerabilityTypeSqlInjection)
			continue
		}
		checkFinding(t, c.name+"/b", second, constants.VulnerabilityTypeSqlInjection, queryPrefix+c.second+querySuffix, fromBody(c.second))
		if event, _ := second.event(t); len(event.Sources) != 1 {
			t.Errorf("%s: sources of request B %+v, want only its body", c.name, event.Sources)
		}
	}
}
