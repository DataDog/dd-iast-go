// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"encoding/json"
	"io"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// firstJSON reports whether the build has the first implementation of encoding/json: the decoder of the second
// one has a decoder of the jsontext package.
func firstJSON() bool {
	_, second := reflect.TypeOf(json.Decoder{}).FieldByName("dec")
	return !second
}

// requireJSONBuild skips a test of the encoding/json hooks in a build with no instrumentation, and checks that
// the layout check finds the implementation of encoding/json that the build has. It runs before the test
// starts its child process.
func requireJSONBuild(t *testing.T) {
	t.Helper()
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	if want := map[bool]string{true: "v1", false: "v2"}[firstJSON()]; knobs.JSONVariant() != want {
		t.Fatalf("the layout check finds the implementation %q of encoding/json, want %q", knobs.JSONVariant(), want)
	}
}

// jsonDisabled starts the log line that says that the wrappers of the implementation of this build are off.
func jsonDisabled() string {
	if firstJSON() {
		return "encoding/json taint propagation disabled: "
	}
	return "encoding/json/v2 taint propagation disabled: "
}

// jsonHookNames returns the names that the self-test gives to the hooks of the implementation of this build.
func jsonHookNames() []string {
	if firstJSON() {
		return []string{"(*Decoder).refill", "unquoteBytes", "(*decodeState).valueQuoted", "(*decodeState).literalStore", "(*decodeState).unmarshal"}
	}
	return []string{"(*Decoder).Decode", "jsontext.(*Decoder).ReadValue", "jsontext.(*decoderState).fetch", "v2.Unmarshal", "v2.makeString",
		"v2.unmarshalObjectAny", "jsonwire.AppendUnquote", "jsontext.(*Decoder).UnreadBuffer"}
}

// pendingRecordBytes is the size of the records that the worker of the range store has not taken back yet,
// below which a test continues. It is 1/8 of the smallest size that fills the queue of 1 processor.
const pendingRecordBytes = 16 << 10

// waitForRangeStore waits until the worker of the range store has taken back the records of the labels that
// are gone. The runtime puts these records in a queue of fixed size for each processor, and the worker empties
// the queues. When a queue is full, the runtime drops each new label until the worker runs. A test that changes
// many labels calls this wait between its steps, so that no step starts with a queue that is almost full.
func waitForRangeStore(t *testing.T) {
	t.Helper()
	const limit = 30 * time.Second
	start := time.Now()
	for heapranges.ReadMemoryStats().PendingBytes > pendingRecordBytes {
		if waited := time.Since(start); waited > limit {
			t.Fatalf("the worker of the range store did not take back %d bytes of records after %s", heapranges.ReadMemoryStats().PendingBytes, waited.Round(time.Millisecond))
		}
		time.Sleep(time.Millisecond)
	}
}

// collectThenWaitForRangeStore frees the labelled objects that are garbage, then waits for the worker. The
// garbage collector puts the records of all these objects in the queues at 1 time: a test calls this function
// to make this occur between 2 steps, and not during a step.
func collectThenWaitForRangeStore(t *testing.T) {
	t.Helper()
	runtime.GC()
	waitForRangeStore(t)
}

func requireJSONHooks(t *testing.T) {
	t.Helper()
	if !knobs.JSONReady() {
		t.Fatal("the encoding/json wrappers are off")
	}
}

// bodyReader gives its data as the body of a request does: it labels the bytes of each read with the source B,
// with the kind of memory that the application can write, or with the private kind when the caller recorded
// that this reader writes into its own array.
type bodyReader struct {
	data  []byte
	label heapranges.Origin
	// size is the largest number of bytes of 1 read. 0 means no limit.
	size int
	// clean is the number of bytes, from the offset cleanFrom of the data, that get no label, or the label
	// other when it is not 0.
	cleanFrom, clean int
	other            heapranges.Origin
	off              int
	// private counts the reads that had the private kind.
	private int
}

func (r *bodyReader) Read(p []byte) (int, error) {
	kind := heapranges.Exposed
	if heapranges.TakePrivateRead(unsafe.Pointer(r)) { //nolint:gosec // The reader stays live through the call.
		kind = heapranges.Private
		r.private++
	}
	if r.off == len(r.data) {
		return 0, io.EOF
	}
	n := min(len(p), len(r.data)-r.off)
	if r.size > 0 {
		n = min(n, r.size)
	}
	copy(p, r.data[r.off:r.off+n])
	start := unsafe.Pointer(unsafe.SliceData(p)) //nolint:gosec // The buffer stays live through the calls.
	heapranges.Clear(start, uintptr(n))
	for i := 0; i < n; {
		at := r.off + i
		end := n
		switch {
		case at < r.cleanFrom:
			end = min(n, r.cleanFrom-r.off)
		case at < r.cleanFrom+r.clean:
			end = min(n, r.cleanFrom+r.clean-r.off)
			if r.other != 0 {
				heapranges.SetLabel(unsafe.Add(start, i), uintptr(end-i), r.other, kind)
			}
			i = end
			continue
		}
		heapranges.SetLabel(unsafe.Add(start, i), uintptr(end-i), r.label, kind)
		i = end
	}
	r.off += n
	return n, nil
}

type jsonDocument struct {
	Name    string `json:"name"`
	Escaped string `json:"escaped"`
	Count   string `json:"count,string"`
	Pad     string `json:"pad"`
}

func TestJSONRanges(t *testing.T) {
	requireJSONBuild(t)
	bothTrustRules(t, func(c *readerCase) {
		requireJSONHooks(t)
		pad := strings.Repeat("p", 700)
		document := `{"name":"request-value","escaped":"a\tbé\"c","count":"\"12\"","pad":"` + pad + `"}`

		c.run("decoder on a body, private buffer", func(t *testing.T) {
			body := &bodyReader{data: []byte(document), label: c.b, size: 300}
			var value jsonDocument
			if err := json.NewDecoder(body).Decode(&value); err != nil {
				t.Fatal(err)
			}
			if value.Name != "request-value" || value.Escaped != "a\tbé\"c" || value.Count != "12" || value.Pad != pad {
				t.Fatalf("decoded %+v", value)
			}
			if body.private == 0 {
				t.Error("no read had the private kind")
			}
			// No label of this decode is on memory that the application can write: both trust rules accept it.
			for what, got := range map[string]string{"plain": value.Name, "padding": value.Pad, "escaped": value.Escaped} {
				if mask := c.mask(got); mask != repeat("B", len(got)) {
					t.Errorf("%s: %s string: mask %s", c.name, what, mask)
				}
			}
		})

		c.run("token with a clean byte", func(t *testing.T) {
			at := strings.Index(document, "request-value") + 3
			body := &bodyReader{data: []byte(document), label: c.b, cleanFrom: at, clean: 1}
			var value jsonDocument
			if err := json.NewDecoder(body).Decode(&value); err != nil {
				t.Fatal(err)
			}
			if mask := c.mask(value.Name); mask != repeat(".", len(value.Name)) {
				t.Errorf("%s: a value with a byte of no request has the mask %s", c.name, mask)
			}
			if mask := c.mask(value.Pad); mask != repeat("B", len(value.Pad)) {
				t.Errorf("%s: the next value has the mask %s", c.name, mask)
			}
		})

		dropped := heapranges.DroppedWrites()
		moreJSONRanges(c)
		if got := heapranges.DroppedWrites() - dropped; got != 0 {
			t.Errorf("the runtime dropped %d labels of the test", got)
		}
	})
}
