// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"bytes"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func requestBody(t testing.TB) (*http.Request, unsafe.Pointer) {
	t.Helper()
	r := readRequest(t, "POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\n\r\nbody")
	return r, reflect.ValueOf(r.Body).UnsafePointer()
}

func bytesStart(b []byte) unsafe.Pointer {
	return unsafe.Pointer(unsafe.SliceData(b)) //nolint:gosec // The tests keep their buffers live.
}

func TestBodyLabelsWithFakeBackend(t *testing.T) {
	f := fake()
	table := newTable(2, f.backend())
	owner := table.start(1)
	s := &table.slots[0]
	r, receiver := requestBody(t)
	table.registerBody(owner, r.Body)
	before := executedSources()[constants.OriginHttpRequestBody]

	buffer := []byte("0123456789")
	label := heapranges.Origin(uint64(owner))
	table.labelBody(receiver, bytesStart(buffer), 4)
	table.labelBody(receiver, bytesStart(buffer[4:]), 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		table.labelBody(receiver, bytesStart(buffer[5:]), 5)
	}()
	<-done
	want := []fakeCall{
		{clear: true, p: bytesStart(buffer), n: 4}, {p: bytesStart(buffer), n: 4, origin: label, kind: heapranges.Recorded},
		{clear: true, p: bytesStart(buffer[4:]), n: 1}, {p: bytesStart(buffer[4:]), n: 1, origin: label, kind: heapranges.Recorded},
		{clear: true, p: bytesStart(buffer[5:]), n: 5}, {p: bytesStart(buffer[5:]), n: 5, origin: label, kind: heapranges.Recorded},
	}
	if got := f.recorded(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %+v, want %+v", got, want)
	}
	if source, ok := s.source(0); !ok || source != (model.Source{Origin: constants.OriginHttpRequestBody, Value: "0123456789"}) {
		t.Fatalf("body source = %+v", source)
	}
	if got := executedSources()[constants.OriginHttpRequestBody] - before; got != 1 {
		t.Fatalf("the body source was counted %d times", got)
	}

	// A body of another request, and a body that no request registered, change nothing here.
	_, unknown := requestBody(t)
	table.labelBody(unknown, bytesStart(buffer), 4)
	if len(f.recorded()) != len(want) {
		t.Fatal("a body with no registration was labelled")
	}

	s.mu.Lock()
	busy := telemetry.TaintDropped[telemetry.OwnerBusy].Load()
	table.labelBody(receiver, bytesStart(buffer), 4)
	s.mu.Unlock()
	if len(f.recorded()) != len(want) || telemetry.TaintDropped[telemetry.OwnerBusy].Load()-busy != 1 {
		t.Fatal("a busy slot labelled the read, or did not count it")
	}

	f.acceptSet.Store(false)
	refused := telemetry.TaintDropped[telemetry.TaintSetRefused].Load()
	table.labelBody(receiver, bytesStart(buffer), 4)
	f.acceptSet.Store(true)
	if telemetry.TaintDropped[telemetry.TaintSetRefused].Load()-refused != 1 {
		t.Fatal("a refused body label was not counted")
	}

	table.finish(1)
	calls := len(f.recorded())
	table.labelBody(receiver, bytesStart(buffer), 4)
	if len(f.recorded()) != calls {
		t.Fatal("a read after the owner closed was labelled")
	}

	// With no free record, the bytes get a label with no source.
	owner = table.start(2)
	r, receiver = requestBody(t)
	table.registerBody(owner, r.Body)
	for i := 0; i < 256; i++ {
		if !table.addSource(owner, bytesStart(buffer), 4, heapranges.Immutable, constants.OriginHttpRequestPath, "", "v") {
			t.Fatal("cannot fill the records")
		}
	}
	full := telemetry.TaintDropped[telemetry.RegistryFull].Load()
	table.labelBody(receiver, bytesStart(buffer), 4)
	table.labelBody(receiver, bytesStart(buffer), 4)
	if f.lastOrigin.Load() != 0 || telemetry.TaintDropped[telemetry.RegistryFull].Load()-full != 1 {
		t.Fatal("a body with no record did not get one unknown label")
	}
	table.finish(2)
}

func feedBody(t testing.TB, table *table, receiver unsafe.Pointer, data []byte, sizes []int) {
	t.Helper()
	for i := 0; len(data) != 0; i++ {
		n := 1
		if len(sizes) != 0 {
			n = sizes[i%len(sizes)]
		}
		if n < 1 {
			n = 1
		}
		n = min(n, len(data))
		chunk := append([]byte(nil), data[:n]...)
		table.labelBody(receiver, bytesStart(chunk), uintptr(n))
		data = data[n:]
	}
}

func checkBodyValue(t testing.TB, data []byte, sizes []int, limit uint64) {
	t.Helper()
	previous := config.TruncationMaxValue
	config.TruncationMaxValue = limit
	defer func() { config.TruncationMaxValue = previous }()
	table := newTable(1, fake().backend())
	owner := table.start(1)
	defer table.finish(1)
	r, receiver := requestBody(t)
	table.registerBody(owner, r.Body)
	feedBody(t, table, receiver, data, sizes)
	s := &table.slots[0]
	if int(s.arenaUsed) > len(s.arena) {
		t.Fatalf("arena use = %d", s.arenaUsed)
	}
	if len(data) == 0 {
		if s.recordCount != 0 {
			t.Fatal("an empty body made a record")
		}
		return
	}
	got, ok := s.source(0)
	value, truncated := valuePrefix(string(data), limit)
	want := model.Source{Origin: constants.OriginHttpRequestBody, Value: value}
	if truncated {
		want.Truncated = model.TruncatedSideRight
	}
	if 4*limit > uint64(len(s.arena)) {
		// The arena is smaller than the reservation: the value is the longest prefix of whole characters that fits.
		if !ok || !strings.HasPrefix(string(data), got.Value) || len(got.Value) > len(s.arena) || len(got.Value)+4 <= min(len(data), len(s.arena)) ||
			(len(got.Value) < len(data)) != (got.Truncated == model.TruncatedSideRight) {
			t.Fatalf("body source with a full arena: %d bytes of %d, truncated %v", len(got.Value), len(data), got.Truncated)
		}
		return
	}
	if !ok || got != want {
		t.Fatalf("body source = %+v, want %+v (sizes %v, limit %d)", got, want, sizes, limit)
	}
}

func TestBodyRecordValue(t *testing.T) {
	text := []byte("héllo wörld, ça va? \xff\xfe 日本語 \xe6\x97 end")
	for _, sizes := range [][]int{{len(text)}, {1}, {2}, {3, 1}, {5, 7, 2}} {
		for _, limit := range []uint64{0, 1, 4, 5, 6, 22, 23, 250} {
			checkBodyValue(t, text, sizes, limit)
		}
	}
	large := bytes.Repeat([]byte("日本語"), 30000)
	checkBodyValue(t, large, []int{4096}, 250)
	checkBodyValue(t, large, []int{4096}, 1<<20)
	checkBodyValue(t, large[:65537], []int{1000}, 1<<20)
}

func FuzzBodySourceValue(f *testing.F) {
	f.Add([]byte("héllo wörld"), uint8(3), uint8(2), uint8(4))
	f.Add([]byte("\xff\xfe\xe6\x97"), uint8(1), uint8(1), uint8(1))
	f.Add(bytes.Repeat([]byte("日"), 400), uint8(7), uint8(0), uint8(250))
	f.Fuzz(func(t *testing.T, data []byte, first, second, limit uint8) {
		checkBodyValue(t, data, []int{int(first), int(second)}, uint64(limit))
	})
}

func TestBodyIdentityHasNoDataRace(t *testing.T) {
	type registered struct {
		request *http.Request
		buffer  []byte
		owner   heapranges.Owner
	}
	f := fake()
	var labels, wrong atomic.Int64
	var expected sync.Map // buffer address -> owner
	f.track(func(p unsafe.Pointer, origin heapranges.Origin) {
		if owner, ok := expected.Load(uintptr(p)); ok {
			labels.Add(1)
			if origin.Owner() != owner.(heapranges.Owner) {
				wrong.Add(1)
			}
		}
	})
	table := newTable(2, f.backend())
	const rounds = uint64(10000)
	bodies := make(chan registered, 4)
	finish := make(chan uint64, 4)
	var workers sync.WaitGroup
	for worker := range uint64(2) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for round := range rounds / 2 {
				id := worker*rounds + round + 1
				owner := table.start(id)
				if owner == heapranges.NoOwner {
					continue
				}
				r, _ := requestBody(t)
				body := registered{request: r, buffer: make([]byte, 16), owner: owner}
				expected.Store(uintptr(bytesStart(body.buffer)), owner)
				table.registerBody(owner, r.Body)
				bodies <- body
				finish <- id
			}
		}()
	}
	var readers sync.WaitGroup
	for range 2 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for body := range bodies {
				receiver := reflect.ValueOf(body.request.Body).UnsafePointer()
				table.labelBody(receiver, bytesStart(body.buffer), 8)
				table.labelBody(receiver, bytesStart(body.buffer), 8)
			}
		}()
	}
	var finishers sync.WaitGroup
	for range 2 {
		finishers.Add(1)
		go func() {
			defer finishers.Done()
			for id := range finish {
				table.finish(id)
			}
		}()
	}
	workers.Wait()
	close(bodies)
	close(finish)
	readers.Wait()
	finishers.Wait()
	if wrong.Load() != 0 {
		t.Fatalf("%d of %d body labels name another owner", wrong.Load(), labels.Load())
	}
	if labels.Load() == 0 {
		t.Fatal("no body read was labelled: the test did not exercise the label path")
	}
}
