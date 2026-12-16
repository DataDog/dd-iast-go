// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bytes"
	"database/sql"
	"io"
	"net/http"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
)

// sharedLabels runs the cases of one transport with one trust rule for labels on memory that the application
// can write: the default rule trusts such a label while its bytes are equal to the copy that was taken with the
// label, and the other rule never trusts it.
type sharedLabels struct {
	t         *testing.T
	tr        transport
	director  *director
	db        *sql.DB
	failed    *problems
	neverRule bool
	checks    *[]func(sent []sentSpan)
}

// longValue returns a value of 48 bytes that starts with the tag. A shorter result of a conversion can stay on
// the stack, where taint is not tracked.
func longValue(tag string) string { return sizedValue(tag, 48) }

// sizedValue returns a value of n bytes that starts with the tag. When the runtime has no free record for a
// label that it must write, it stops trusting the memory block of the object, and this block holds objects of
// one size. A case that takes all the records uses a size that no other case uses, so that it does not change
// the result of the cases that run after it.
func sizedValue(tag string, n int) string {
	return (tag + "-" + strings.Repeat("0123456789", n/10+1))[:n]
}

// noFreeRecord takes all the records of the runtime, and keeps this state until restore runs. A garbage
// collection frees the records of dead objects, so there is none in this state.
func (s *sharedLabels) noFreeRecord() (restore func()) {
	gcPercent := debug.SetGCPercent(-1)
	first := testcontrol.ExhaustRecords()
	// A refill that was in progress when the worker stopped can add records: it ends in less than one period
	// of the worker, which is 10 ms.
	time.Sleep(25 * time.Millisecond)
	second := testcontrol.ExhaustRecords()
	noFreeTaintMemory.Store(true)
	return func() {
		noFreeTaintMemory.Store(false)
		second()
		first()
		debug.SetGCPercent(gcPercent)
	}
}

// recordDrops returns the number of labels that the runtime did not write for lack of a record.
func recordDrops() uint64 {
	return telemetry.TaintDropped[telemetry.TaintSetRefused].Load() + heapranges.DroppedWrites()
}

// requireRecordDrop fails the test unless the runtime lacked a record for a label since before. A case that
// expects no finding because of this state is then sure that the state was there.
func (s *sharedLabels) requireRecordDrop(name string, before uint64) {
	if recordDrops() == before {
		s.failed.add("%s: the runtime had a free record for each label", name)
	}
}

func (s *sharedLabels) name(scenario string) string {
	rule := "snapshot-rule"
	if s.neverRule {
		rule = "never-trust-rule"
	}
	return s.tr.name + "/" + rule + "/" + scenario
}

func post(body string) request {
	return request{method: http.MethodPost, target: "/", contentType: "text/plain", body: strings.NewReader(body)}
}

func (s *sharedLabels) sink(r *http.Request, value string) { runQuery(r.Context(), s.db, value) }

func (s *sharedLabels) readFull(r *http.Request, buffer []byte) {
	if _, err := io.ReadFull(r.Body, buffer); err != nil {
		s.failed.add("%s: body read: %v", r.Header.Get("X-Case"), err)
	}
}

func (s *sharedLabels) check(check func(sent []sentSpan)) { *s.checks = append(*s.checks, check) }

// expectBody checks the finding of a value that is the whole body of the request, in memory that the
// application can write. Only the default rule trusts its label.
func (s *sharedLabels) expectBody(name, body string) {
	s.check(func(sent []sentSpan) {
		span := spanOf(s.t, sent, name)
		if s.neverRule {
			checkNoFinding(s.t, name, span, constants.VulnerabilityTypeSqlInjection)
			return
		}
		checkFinding(s.t, name, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+body+querySuffix,
			taintedPart{value: body, origin: constants.OriginHttpRequestBody, source: body})
	})
}

func (s *sharedLabels) expectNoFinding(name string) {
	s.check(func(sent []sentSpan) {
		span := spanOf(s.t, sent, name)
		checkNoFinding(s.t, name, span, constants.VulnerabilityTypeSqlInjection)
		if event, _ := span.event(s.t); len(event.Sources) != 0 {
			s.t.Errorf("%s: the report has sources: %+v", name, event.Sources)
		}
	})
}

func (s *sharedLabels) expectAbsent(name, text string) {
	s.check(func(sent []sentSpan) {
		if bytes.Contains(spanOf(s.t, sent, name).raw, []byte(text)) {
			s.t.Errorf("%s: the span has %q, which is data of another request", name, text)
		}
	})
}

// overwrittenByOtherRequest: request B reads its body, then the application copies other bytes of request A
// over it.
func (s *sharedLabels) overwrittenByOtherRequest() {
	first, second := longValue("overwritten-body-a"), longValue("overwritten-body-b")
	a := s.director.hold(s.t, s.tr, s.name("overwritten/a"), post(first))
	other := make([]byte, len(first))
	a.run(func(r *http.Request) { s.readFull(r, other) })
	s.director.serve(s.t, s.tr, s.name("overwritten/b"), post(second), func(r *http.Request) {
		buffer := make([]byte, len(second))
		s.readFull(r, buffer)
		copy(buffer, other)
		s.sink(r, reportToString(buffer))
	})
	s.director.serve(s.t, s.tr, s.name("overwritten/control"), post(second), func(r *http.Request) {
		buffer := make([]byte, len(second))
		s.readFull(r, buffer)
		s.sink(r, reportToString(buffer))
	})
	a.release()
	s.expectNoFinding(s.name("overwritten/b"))
	s.expectBody(s.name("overwritten/control"), second)
}

// overwrittenWithSameBytes: the application copies bytes of request A over a part of the body of request B that
// has the same bytes.
func (s *sharedLabels) overwrittenWithSameBytes() {
	const half = 24
	first, second := "same-bytes-in-2-bodies:tail-of-request-a-aaaaaaaa", "same-bytes-in-2-bodies:tail-of-request-b-bbbbbbbb"
	a := s.director.hold(s.t, s.tr, s.name("same-bytes/a"), post(first))
	other := make([]byte, len(first))
	a.run(func(r *http.Request) { s.readFull(r, other) })
	b := s.director.hold(s.t, s.tr, s.name("same-bytes/b"), post(second))
	b.run(func(r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) != len(second) {
			s.failed.add("%s: read %d bytes: %v", r.Header.Get("X-Case"), len(body), err)
			return
		}
		copy(body[:half], other[:half])
		s.sink(r, reportToString(body))
	})
	// Request A uses its own bytes while request B is open.
	a.run(func(r *http.Request) { s.sink(r, reportToString(other)) })
	b.release()
	a.release()
	s.expectBody(s.name("same-bytes/a"), first)
	s.expectBody(s.name("same-bytes/b"), second)
	s.expectAbsent(s.name("same-bytes/a"), "request-b")
	s.expectAbsent(s.name("same-bytes/b"), "request-a")
}

// changedBuffer: the application changes a byte of a buffer that holds the body, after a first use.
func (s *sharedLabels) changedBuffer() {
	body := longValue("body-in-a-buffer")
	s.director.serve(s.t, s.tr, s.name("changed-buffer"), post(body), func(r *http.Request) {
		// A buffer that grows moves its bytes with a copy that has no hook.
		buffer := bytes.NewBuffer(make([]byte, 0, 4096))
		if _, err := buffer.ReadFrom(r.Body); err != nil {
			s.failed.add("%s: %v", r.Header.Get("X-Case"), err)
		}
		s.sink(r, reportToString(buffer.Bytes()))
		buffer.Bytes()[0] = 'X'
		s.sink(r, reportToString(buffer.Bytes()))
	})
	// The second use has no finding: with a second finding, the span would have 2.
	s.expectBody(s.name("changed-buffer"), body)
}

const changingUses = 5

// changingOtherHalf: a goroutine changes the second half of the body buffer all the time, and the sink uses
// only the first half.
func (s *sharedLabels) changingOtherHalf() {
	const half = 32
	body := longValue("first-half-is-stable") + longValue("second-half-changes")
	body = body[:2*half]
	name := s.name("changing-half")
	s.director.serve(s.t, s.tr, name, post(body), func(r *http.Request) {
		buffer := make([]byte, len(body))
		s.readFull(r, buffer)
		var changes atomic.Int64
		stop, stopped := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(stopped)
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				buffer[half+i%half] ^= 1
				changes.Add(1)
			}
		}()
		for range changingUses {
			seen := changes.Load()
			for deadline := time.Now().Add(directorPatience); changes.Load() == seen && time.Now().Before(deadline); {
				runtime.Gosched()
			}
			s.sink(r, reportToString(buffer[:half]))
		}
		close(stop)
		<-stopped
	})
	s.check(func(sent []sentSpan) {
		event, _ := spanOf(s.t, sent, name).event(s.t)
		findings := findingsOf(event, constants.VulnerabilityTypeSqlInjection)
		want := changingUses
		if s.neverRule {
			want = 0
		}
		if len(findings) != want {
			s.t.Errorf("%s: %d findings, want %d", name, len(findings), want)
		}
		for _, finding := range findings {
			text, parts := evidenceOf(event, finding)
			// The report has the body as the request sent it.
			if want := (taintedPart{value: body[:half], origin: constants.OriginHttpRequestBody, source: body}); text != queryPrefix+body[:half]+querySuffix || len(parts) != 1 || parts[0] != want {
				s.t.Errorf("%s: evidence %q with %+v, want the first half of the body", name, text, parts)
			}
		}
	})
}

// memoryKinds: a label on memory that the application cannot write needs no copy of the bytes, so both rules
// trust it. A label on other memory needs the copy.
func (s *sharedLabels) memoryKinds() {
	header := longValue("header-value")
	withHeader := request{target: "/", headers: map[string]string{"X-Value": header}}
	fromHeader := taintedPart{value: header, origin: constants.OriginHttpRequestHeader, name: "X-Value", source: header}

	name := s.name("kinds/header")
	s.director.serve(s.t, s.tr, name, withHeader, func(r *http.Request) { s.sink(r, r.Header.Get("X-Value")) })
	s.check(func(sent []sentSpan) {
		checkFinding(s.t, name, spanOf(s.t, sent, name), constants.VulnerabilityTypeSqlInjection, queryPrefix+header+querySuffix, fromHeader)
	})

	converted := s.name("kinds/bytes-of-string")
	s.director.serve(s.t, s.tr, converted, withHeader, func(r *http.Request) {
		s.sink(r, reportToString(reportToBytes(r.Header.Get("X-Value"))))
	})
	s.check(func(sent []sentSpan) {
		span := spanOf(s.t, sent, converted)
		if s.neverRule {
			checkNoFinding(s.t, converted, span, constants.VulnerabilityTypeSqlInjection)
			return
		}
		checkFinding(s.t, converted, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+header+querySuffix, fromHeader)
	})

	body := longValue("body-for-each-kind")
	s.director.serve(s.t, s.tr, s.name("kinds/read-all"), post(body), func(r *http.Request) {
		result, err := io.ReadAll(r.Body)
		if err != nil {
			s.failed.add("%s: %v", r.Header.Get("X-Case"), err)
		}
		s.sink(r, reportToString(result))
	})
	s.expectBody(s.name("kinds/read-all"), body)
	s.director.serve(s.t, s.tr, s.name("kinds/buffer"), post(body), func(r *http.Request) {
		buffer := bytes.NewBuffer(make([]byte, 0, 4096))
		if _, err := buffer.ReadFrom(r.Body); err != nil {
			s.failed.add("%s: %v", r.Header.Get("X-Case"), err)
		}
		s.sink(r, reportToString(buffer.Bytes()))
	})
	s.expectBody(s.name("kinds/buffer"), body)

	// The copies of the body bytes of a request have 64 KiB: the bytes of a later read have a label that
	// cannot be trusted. With a shorter first read, the same bytes have a label that the default rule trusts.
	const copies = 64 << 10
	tail := longValue("after-the-copies")
	for scenario, before := range map[string]int{"kinds/no-room-for-a-copy": copies, "kinds/room-for-a-copy": copies / 2} {
		name := s.name(scenario)
		s.director.serve(s.t, s.tr, name, post(strings.Repeat("x", before)+tail), func(r *http.Request) {
			s.readFull(r, make([]byte, before))
			rest := make([]byte, len(tail))
			s.readFull(r, rest)
			s.sink(r, reportToString(rest))
		})
		if before == copies || s.neverRule {
			s.expectNoFinding(name)
			continue
		}
		s.check(func(sent []sentSpan) {
			event, _ := spanOf(s.t, sent, name).event(s.t)
			findings := findingsOf(event, constants.VulnerabilityTypeSqlInjection)
			if len(findings) != 1 {
				s.t.Errorf("%s: %d findings, want 1", name, len(findings))
				return
			}
			if text, parts := evidenceOf(event, findings[0]); text != queryPrefix+tail+querySuffix || len(parts) != 1 || parts[0].value != tail || parts[0].origin != constants.OriginHttpRequestBody {
				s.t.Errorf("%s: evidence %q with %+v, want the end of the body", name, text, parts)
			}
		})
	}
}

// ownedRange reports whether a range of the memory is a trusted label of one of the owners.
func ownedRange(p unsafe.Pointer, n int, owners ...heapranges.Owner) bool {
	for _, r := range heapranges.Ranges(p, uintptr(n), nil) {
		for _, owner := range owners {
			if r.Flags&1 == 0 && owner != heapranges.NoOwner && r.Origin.Owner() == owner {
				return true
			}
		}
	}
	return false
}

// noRecordForClear: request B reads its body over a part of the labels of request A, when the runtime has no
// free record to cut the label of A.
func (s *sharedLabels) noRecordForClear() {
	first, second := sizedValue("no-record-body-a", 96), sizedValue("no-record-body-b", 40)
	if !s.neverRule {
		control := s.name("no-record/control")
		s.director.serve(s.t, s.tr, control, post(second), func(r *http.Request) {
			buffer := make([]byte, 80)
			s.readFull(r, buffer[:len(second)])
			s.sink(r, reportToString(buffer[:len(second)]))
		})
		s.expectBody(control, second)
	}
	a := s.director.hold(s.t, s.tr, s.name("no-record/a"), post(first))
	pooled := make([]byte, len(first))
	var owners [2]heapranges.Owner
	a.run(func(r *http.Request) {
		owners[0] = heapranges.GoroutineOwner()
		s.readFull(r, pooled)
		// The read of request B must find the label of request A on the buffer. The rule that never trusts
		// writable bytes hides the owner of the label, not the label.
		ranges := heapranges.Ranges(unsafe.Pointer(unsafe.SliceData(pooled)), uintptr(len(pooled)), nil) //nolint:gosec // The buffer stays live through the call.
		if len(ranges) != 1 || ranges[0].Off != 0 || int(ranges[0].Len) != len(pooled) || (!s.neverRule && ranges[0].Origin.Owner() != owners[0]) {
			s.failed.add("%s: ranges of the pooled buffer %+v, want one label of the request on its %d bytes", r.Header.Get("X-Case"), ranges, len(pooled))
		}
	})
	restore := s.noFreeRecord()
	b := s.director.hold(s.t, s.tr, s.name("no-record/b"), post(second))
	b.run(func(r *http.Request) {
		owners[1] = heapranges.GoroutineOwner()
		drops := recordDrops()
		s.readFull(r, pooled[:len(second)])
		s.requireRecordDrop(r.Header.Get("X-Case"), drops)
		if ownedRange(unsafe.Pointer(unsafe.SliceData(pooled)), len(pooled), owners[:]...) { //nolint:gosec // The buffer stays live through the call.
			s.failed.add("%s: the buffer has a label that a request trusts", r.Header.Get("X-Case"))
		}
	})
	restore()
	b.run(func(r *http.Request) { s.sink(r, reportToString(pooled)) })
	a.run(func(r *http.Request) { s.sink(r, reportToString(pooled)) })
	b.release()
	a.release()
	s.expectNoFinding(s.name("no-record/a"))
	s.expectNoFinding(s.name("no-record/b"))
}

// sharedHeader holds requests of one HTTP/2 connection that have the same header value. The connection keeps
// one string for a header that the client sends again.
func (s *sharedLabels) sharedHeader(scenario string, size, requests int, beforeSecond func() (restore func())) []*heldRequest {
	value := sizedValue("shared-"+scenario, size)
	var held []*heldRequest
	var data [3]*byte
	restore := func() {}
	for i := range requests {
		exhausted := i == 1 && beforeSecond != nil
		if exhausted {
			restore = beforeSecond()
		}
		name := s.name("shared-header/" + scenario + "/" + string(rune('a'+i)))
		drops := recordDrops()
		request := s.director.hold(s.t, s.tr, name, request{target: "/", headers: map[string]string{"X-Shared": value}})
		if exhausted {
			s.requireRecordDrop(name, drops)
		}
		request.run(func(r *http.Request) { data[i] = unsafe.StringData(r.Header.Get("X-Shared")) }) //nolint:gosec // The pointer is only an identity.
		held = append(held, request)
		if data[i] == nil || data[i] != data[0] {
			restore()
			s.t.Fatalf("%s: the request does not share the memory of the header value with the first request", name)
		}
	}
	// Every request sees the label of the others on its own header value: no request can trust it.
	for _, request := range held {
		request.run(func(r *http.Request) {
			value := r.Header.Get("X-Shared")
			ranges := rangesOfString(value)
			conflict := len(ranges) == 1 && int(ranges[0].Len) == len(value) && (ranges[0].Flags&1 != 0 || ranges[0].Origin.Owner() == heapranges.NoOwner)
			if !conflict {
				s.failed.add("%s: ranges of the shared header value %+v, want one range that no request owns", r.Header.Get("X-Case"), ranges)
			}
		})
	}
	restore()
	return held
}

func (s *sharedLabels) sharedHeaderOnOneConnection() {
	sinkHeader := func(r *http.Request) { s.sink(r, r.Header.Get("X-Shared")) }
	// The first request opens the connection that the others use.
	s.director.serve(s.t, s.tr, s.name("shared-header/open"), request{target: "/"}, func(*http.Request) {})
	for _, scenario := range []struct {
		name     string
		requests int
		order    []int
		exhaust  bool
	}{
		{name: "first-uses-first", requests: 2, order: []int{0, 1}},
		{name: "second-uses-first", requests: 2, order: []int{1, 0}},
		{name: "third-request", requests: 3, order: []int{2, 0, 1}},
		{name: "no-record", requests: 2, order: []int{0, 1}, exhaust: true},
	} {
		var beforeSecond func() func()
		size := 48
		if scenario.exhaust {
			beforeSecond, size = s.noFreeRecord, 112
		}
		held := s.sharedHeader(scenario.name, size, scenario.requests, beforeSecond)
		for _, index := range scenario.order {
			held[index].run(sinkHeader)
		}
		for _, request := range held {
			request.release()
			s.expectNoFinding(request.name)
		}
	}

	// After the first request ended, the label of the next request replaces its label.
	value := longValue("shared-then-replaced")
	withHeader := request{target: "/", headers: map[string]string{"X-Shared": value}}
	var first, second *byte
	s.director.serve(s.t, s.tr, s.name("shared-header/replaced/a"), withHeader, func(r *http.Request) {
		first = unsafe.StringData(r.Header.Get("X-Shared")) //nolint:gosec // The pointer is only an identity.
	})
	name := s.name("shared-header/replaced/b")
	s.director.serve(s.t, s.tr, name, withHeader, func(r *http.Request) {
		second = unsafe.StringData(r.Header.Get("X-Shared")) //nolint:gosec // The pointer is only an identity.
		sinkHeader(r)
	})
	if first == nil || first != second {
		s.t.Fatalf("%s: the request does not share the memory of the header value with the request before it", name)
	}
	s.check(func(sent []sentSpan) {
		checkFinding(s.t, name, spanOf(s.t, sent, name), constants.VulnerabilityTypeSqlInjection, queryPrefix+value+querySuffix,
			taintedPart{value: value, origin: constants.OriginHttpRequestHeader, name: "X-Shared", source: value})
	})
}

// sharedCache keeps a value between requests, as a cache of the application does.
var sharedCache string

// cachedCopy: request A copies its parameter into a cache when the runtime has no free record for the labels
// of the copy. Request B then uses the cache.
func (s *sharedLabels) cachedCopy() {
	first, second := sizedValue("cached-parameter-of-a", 144), longValue("parameter-of-b")
	a := s.director.hold(s.t, s.tr, s.name("cache/a"), request{target: "/?id=" + first})
	restore := s.noFreeRecord()
	a.run(func(r *http.Request) {
		drops := recordDrops()
		sharedCache = reportToString(reportToBytes(r.URL.Query().Get("id")))
		s.requireRecordDrop(r.Header.Get("X-Case"), drops)
	})
	restore()
	name := s.name("cache/b")
	s.director.serve(s.t, s.tr, name, request{target: "/?id=" + second}, func(r *http.Request) {
		if sharedCache != first {
			s.failed.add("%s: the cache has %q", r.Header.Get("X-Case"), sharedCache)
		}
		s.sink(r, sharedCache+"-"+r.URL.Query().Get("id"))
	})
	a.release()
	s.check(func(sent []sentSpan) {
		span := spanOf(s.t, sent, name)
		// The report hides the text of the cache: the evidence has only the other parts of the query.
		checkFinding(s.t, name, span, constants.VulnerabilityTypeSqlInjection, queryPrefix+"-"+second+querySuffix,
			taintedPart{value: second, origin: constants.OriginHttpRequestParameter, name: "id", source: second})
		if event, _ := span.event(s.t); len(event.Sources) != 1 {
			s.t.Errorf("%s: sources %+v, want only the parameter of the request", name, event.Sources)
		}
	})
	s.expectAbsent(name, first)
}

func TestLabelsOnSharedOrChangedStorage(t *testing.T) {
	if childMode(t) == "" {
		runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_DEDUPLICATION_ENABLED=false", "DD_IAST_VULNERABILITIES_PER_REQUEST=10")
		return
	}
	if !testcontrol.Available() {
		t.Fatal("the test controls of the woven runtime are not available")
	}
	db := sourcesDB(t)
	var failed problems
	a := startAgent(t, true)
	var checks []func(sent []sentSpan)
	t.Cleanup(func() { testcontrol.ObservedWritesOnly(false) })
	for _, http2 := range []bool{false, true} {
		for _, neverRule := range []bool{false, true} {
			testcontrol.ObservedWritesOnly(neverRule)
			d := &director{}
			tr := serve(t, httptrace.WrapHandler(d, "test", "test"), http2)
			s := &sharedLabels{t: t, tr: tr, director: d, db: db, failed: &failed, neverRule: neverRule, checks: &checks}
			s.overwrittenByOtherRequest()
			s.overwrittenWithSameBytes()
			s.changedBuffer()
			s.changingOtherHalf()
			s.memoryKinds()
			s.privateBuffers()
			s.transformedCopy()
			s.decoderBuffers()
			s.noRecordForClear()
			s.failedUpdateDropsMark()
			if http2 {
				s.sharedHeaderOnOneConnection()
			}
			s.cachedCopy()
		}
	}
	testcontrol.ObservedWritesOnly(false)
	failed.check(t)
	sent := a.finishedSpans(t)
	for _, check := range checks {
		check(sent)
	}
}
