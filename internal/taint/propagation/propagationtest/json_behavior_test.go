// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges/testcontrol"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

var updateJSONBehavior = flag.Bool("update-json-behavior", false, "write the JSON behavior golden of the implementation of encoding/json of this build; the build must have no instrumentation")

// jsonBehaviorGolden returns the path of the table of the implementation of encoding/json of this build.
func jsonBehaviorGolden() string {
	if firstJSON() {
		return filepath.Join("testdata", "json-behavior.golden")
	}
	return filepath.Join("testdata", "json-behavior-v2.golden")
}

// jsonSource is a reader that follows a script, 1 step for each Read, as behaviorSource does. It labels the
// bytes that it gives as the body of a request does.
type jsonSource struct {
	data  []byte
	label heapranges.Origin
	// steps has 1 word for each Read: a number is the largest count to give ("0" gives no byte and no error),
	// "all" fills the destination, "fail" gives 2 bytes with an error, and "panic" panics. The last step repeats.
	steps []string
	calls *strings.Builder
}

func (s *jsonSource) Read(p []byte) (n int, err error) {
	kind := heapranges.Exposed
	if heapranges.TakePrivateRead(unsafe.Pointer(s)) { //nolint:gosec // The reader stays live through the call.
		kind = heapranges.Private
	}
	step := s.steps[0]
	if len(s.steps) > 1 {
		s.steps = s.steps[1:]
	}
	defer func() { fmt.Fprintf(s.calls, " %s(%d)=%d,%v", step, len(p), n, err) }()
	limit := len(p)
	switch step {
	case "panic":
		panic("the reader panics")
	case "fail":
		limit, err = 2, errBehavior
	case "all":
	default:
		limit, _ = strconv.Atoi(step)
	}
	if len(s.data) == 0 && err == nil {
		return 0, io.EOF
	}
	n = copy(p[:min(limit, len(p))], s.data)
	s.data = s.data[n:]
	if n > 0 {
		heapranges.Clear(bytesData(p), uintptr(n))
		if s.label != 0 {
			heapranges.SetLabel(bytesData(p), uintptr(n), s.label, kind)
		}
	}
	return n, err
}

// callbacks counts the calls of the unmarshal methods of the destination types.
var callbacks int

// rawValue and wordValue keep the bytes that the decoder gives to their method. The text "panic" makes the
// method panic, and the text "spoil" makes it write the byte that comes after its input.
type (
	rawValue  struct{ Got string }
	wordValue struct{ Got string }
)

func (v *rawValue) UnmarshalJSON(data []byte) error {
	callbacks++
	v.Got = string(data)
	switch v.Got {
	case `"panic"`:
		panic("the method panics")
	case `"fail"`:
		return errBehavior
	case `"spoil"`:
		data[:len(data)+1][len(data)] = '!'
	}
	return nil
}

func (v *wordValue) UnmarshalText(text []byte) error {
	callbacks++
	v.Got = string(text)
	if v.Got == "fail" {
		return errBehavior
	}
	return nil
}

type behaviorRecord struct {
	Name   string            `json:"name"`
	Count  int               `json:"count,string"`
	Quoted string            `json:"quoted,string"`
	List   []string          `json:"list"`
	Number json.Number       `json:"number"`
	Bytes  []byte            `json:"bytes"`
	Any    any               `json:"any"`
	Raw    rawValue          `json:"raw"`
	Word   wordValue         `json:"word"`
	Keys   map[wordValue]int `json:"keys"`
	Inner  struct{ Name string }
}

// jsonBehaviorDocuments are the inputs of the table, by name.
func jsonBehaviorDocuments() [][2]string {
	long := strings.Repeat("long value ", 150)
	return [][2]string{
		{"fields", `{"name":"value","count":"12","quoted":"\"q\\n\"","list":["a","b\n"],"number":1.5e3,"bytes":"dmFsdWU=","any":{"k":["v",1,true,null]},"raw":{"x":"y"},"word":"text","keys":{"k1":1,"k2":2},"Inner":{"Name":"inner"}}`},
		{"escapes", `{"name":"aé😀\ud800x\ud800A\udc00\"\\\/\b\f\n\r\t` + "\xff\xc3" + `é","list":["\u0000","` + "\xed\xa0\x80" + `"],"any":"é` + "\xff" + `","word":"wA"}`},
		{"large", `{"name":"` + long + `","list":["` + long + `","\t` + long + `"],"any":["` + long + `"],"raw":"` + long + `"}`},
		{"several", `{"name":"first"} {"name":"second","any":"x"}` + "\n\t" + ` {"name":"` + long + `"}[1,"two"] "three" 4`},
		{"empty", ``},
		{"spaces", " \n\t"},
		{"null", `null`},
		{"wrong types", `{"name":12,"count":12,"list":"a","number":"x","bytes":"!","keys":{"k":"v"},"word":7}`},
		{"quoted values", `{"count":"x","quoted":"12"}`},
		{"unknown field", `{"name":"value","other":"x"}`},
		{"trailing comma", `{"name":"value",}`},
		{"cut string", `{"name":"val`},
		{"cut escape", `{"name":"val\u00`},
		{"wrong escape", `{"name":"\x"}`},
		{"control character", `{"name":"a` + "\x01" + `b"}`},
		{"method panics", `{"name":"value","raw":"panic","word":"after"}`},
		{"method fails", `{"name":"value","raw":"fail","word":"fail","list":["after"]}`},
		{"method writes after its input", `{"raw":"spoil","name":"value"}`},
	}
}

// jsonBehavior decodes each document of the table into each destination, through a decoder on each reader
// script and with Unmarshal, and returns 1 line for each operation: its results, the calls of the methods of
// the destination, and the calls of the reader. label is the label of the bytes of the documents. pace runs
// before each operation.
func jsonBehavior(label heapranges.Origin, pace func()) string {
	var lines strings.Builder
	operation := func(name, step string, run func() string) {
		pace()
		callbacks = 0
		result := func() (result string) {
			defer func() {
				if value := recover(); value != nil {
					result = fmt.Sprintf("panic: %v", value)
				}
			}()
			return run()
		}()
		fmt.Fprintf(&lines, "%s\t%s\t%s\t%d callbacks\n", name, step, result, callbacks)
	}
	destinations := []struct {
		name string
		make func() any
	}{
		{"struct", func() any { return new(behaviorRecord) }},
		{"map", func() any { return new(map[string]any) }},
		{"any", func() any { return new(any) }},
		{"strings", func() any { return new(map[string]string) }},
	}
	show := func(destination any, err error) string {
		return fmt.Sprintf("%#v %v", destination, err)
	}
	sources := [][]string{{"all"}, {"7"}, {"300", "0", "all"}, {"20", "fail", "all"}, {"9", "panic", "all"}}
	for _, document := range jsonBehaviorDocuments() {
		for _, destination := range destinations {
			name := document[0] + ", " + destination.name
			data := []byte(document[1])
			kept = append(kept, data)
			if label != 0 && len(data) != 0 {
				heapranges.SetLabel(bytesData(data), uintptr(len(data)), label, heapranges.Exposed)
			}
			operation(name, "Unmarshal", func() string {
				value := destination.make()
				err := json.Unmarshal(data, value)
				return show(reflectElem(value), err)
			})
			for _, steps := range sources {
				var calls strings.Builder
				decoder := json.NewDecoder(&jsonSource{data: []byte(document[1]), label: label, steps: steps, calls: &calls})
				if destination.name == "any" {
					decoder.UseNumber()
				}
				if destination.name == "struct" && document[0] == "unknown field" {
					decoder.DisallowUnknownFields()
				}
				reader := name + ", reader " + strings.Join(steps, " ")
				for _, step := range []string{"decode", "more", "buffered", "decode", "token", "decode", "offset"} {
					operation(reader, step, func() string {
						calls.Reset()
						var result string
						switch step {
						case "decode":
							value := destination.make()
							err := decoder.Decode(value)
							result = show(reflectElem(value), err)
						case "more":
							result = strconv.FormatBool(decoder.More())
						case "buffered":
							rest, err := io.ReadAll(decoder.Buffered())
							result = fmt.Sprintf("%q %v", rest, err)
						case "token":
							token, err := decoder.Token()
							result = fmt.Sprintf("%#v %v", token, err)
						default:
							result = strconv.FormatInt(decoder.InputOffset(), 10)
						}
						return result + "\treader:" + calls.String()
					})
				}
			}
		}
	}
	return lines.String()
}

// reflectElem returns the value that the pointer destination points to.
func reflectElem(destination any) any {
	switch value := destination.(type) {
	case *behaviorRecord:
		return *value
	case *map[string]any:
		return *value
	case *map[string]string:
		return *value
	case *any:
		return *value
	}
	return destination
}

// jsonTainted reports whether the wrappers give ranges: for a value that the decoder moves to a larger array,
// and for a value with an escape.
func jsonTainted(f fixture) bool {
	// The second implementation of encoding/json keeps the strings that it made, and gives them again for an
	// equal text: each call decodes a text that no earlier call decoded.
	jsonTaintedCalls++
	call := strconv.Itoa(jsonTaintedCalls)
	document := `{"name":"request-value-` + call + `","escaped":"a\tb` + call + `","pad":"` + strings.Repeat("p", 700) + `"}`
	var value jsonDocument
	if err := json.NewDecoder(&bodyReader{data: []byte(document), label: f.b}).Decode(&value); err != nil {
		return false
	}
	return f.mask(value.Name) == repeat("B", len(value.Name)) && len(stringRanges(value.Escaped)) == 1
}

var jsonTaintedCalls int

// restartJSON runs the start checks of the JSON wrappers with no forced failure, and reports whether the
// wrappers are on. See restartReaders.
func restartJSON() bool {
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		knobs.RestartJSON("")
		if knobs.JSONReady() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		runtime.GC()
	}
}

func compareJSONBehavior(t *testing.T, when, got string) {
	t.Helper()
	want, err := os.ReadFile(jsonBehaviorGolden())
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(got, "\n"); lines < 2000 {
		t.Fatalf("%s: the table has %d lines", when, lines)
	}
	wanted := strings.Split(string(want), "\n")
	for i, line := range strings.Split(got, "\n") {
		if i >= len(wanted) || line != wanted[i] {
			t.Fatalf("%s: line %d: %s\nwant: %s", when, i+1, line, strings.Join(wanted[min(i, len(wanted)):min(i+1, len(wanted))], ""))
		}
	}
}

// TestJSONWrappersKeepBehavior compares the results of the implementation of encoding/json of the build, the errors,
// the panics, the calls of the methods of the destination and the calls of the reader, with a table that a
// build with no instrumentation made. In an instrumented build the table runs with tainted documents, so each
// wrapper does its range work, and with clean documents. The table is also the same when a start check turned
// the wrappers off.
func TestJSONWrappersKeepBehavior(t *testing.T) {
	if !build.Instrumented() {
		got := jsonBehavior(0, func() {})
		if *updateJSONBehavior {
			if err := os.WriteFile(jsonBehaviorGolden(), []byte(got), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		compareJSONBehavior(t, "no instrumentation", got)
		return
	}
	layout, minor := jsonDisabled()+"the fields of json.Decoder changed", jsonDisabled()+"unsupported Go version go1.25.0"
	if !firstJSON() {
		layout = jsonDisabled() + "the fields of json.Decoder or of jsontext.Decoder changed"
	}
	if !runChild(t) {
		for _, logged := range []string{layout, minor} {
			if count := strings.Count(childOutput, logged); count != 1 {
				t.Fatalf("the child logged %q %d times:\n%s", logged, count, childOutput)
			}
		}
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer func() { finish() }()
	if !knobs.JSONReady() || !jsonTainted(f) {
		t.Fatal("the JSON wrappers do not work before the checks")
	}
	// The runtime must write a label for each tainted document of the table.
	operations := 0
	pace := func() {
		// A collection after each group of operations keeps the garbage of the table small.
		if operations++; operations%64 == 0 {
			collectThenWaitForRangeStore(t)
			return
		}
		waitForRangeStore(t)
	}
	dropped := heapranges.DroppedWrites()
	compareJSONBehavior(t, "wrappers on, tainted documents", jsonBehavior(f.b, pace))
	if got := heapranges.DroppedWrites() - dropped; got != 0 {
		t.Fatalf("the runtime dropped %d labels of the table", got)
	}
	compareJSONBehavior(t, "wrappers on, clean documents", jsonBehavior(0, pace))
	for _, failure := range []string{"layout", "minor"} {
		failures := telemetry.HeapTaintProbeFailures.Load()
		knobs.RestartJSON(failure)
		if knobs.JSONReady() || telemetry.HeapTaintProbeFailures.Load() != failures+1 {
			t.Fatalf("%s: wrappers on: %v, %d failures counted", failure, knobs.JSONReady(), telemetry.HeapTaintProbeFailures.Load()-failures)
		}
		if jsonTainted(f) {
			t.Fatalf("%s: the wrappers still give ranges", failure)
		}
		compareJSONBehavior(t, "wrappers off: "+failure, jsonBehavior(f.b, pace))
	}
	// The tables used the memory that a request has for the copies of its writable bytes: the last check uses a
	// new request.
	finish()
	collectThenWaitForRangeStore(t)
	f, finish = newFixture(t)
	if !restartJSON() || !jsonTainted(f) {
		t.Fatal("the JSON wrappers do not work after a start with no failure")
	}
}

// TestJSONCircuitBreaker makes the range work of the JSON wrappers fail at its n-th call, in 1 process for each
// n. The failure stops taint tracking for the process, and the table of TestJSONWrappersKeepBehavior stays the
// one of a build with no instrumentation.
func TestJSONCircuitBreaker(t *testing.T) {
	requireJSONBuild(t)
	const tripped = 3
	for n := int64(1); n <= 10; n++ {
		t.Run(strconv.FormatInt(n, 10), func(t *testing.T) {
			if !runChild(t) {
				if count := strings.Count(childOutput, "heap taint tracking stopped: "); count != 1 {
					t.Fatalf("the child logged %d trips:\n%s", count, childOutput)
				}
				return
			}
			mock := mocktracer.Start()
			defer mock.Stop()
			f, finish := newFixture(t)
			defer finish()
			if !knobs.JSONReady() || !jsonTainted(f) {
				t.Fatal("the JSON wrappers do not work before the failure")
			}
			trips := telemetry.HeapTaintTrips.Load()
			knobs.FailJSONAnalysis(n)
			compareJSONBehavior(t, "failure", jsonBehavior(f.b, func() {}))
			if knobs.PendingJSONFailure() != 0 || testcontrol.Gate() != tripped || telemetry.HeapTaintTrips.Load() != trips+1 {
				t.Fatalf("%d calls before the failure, gate %d, %d trips", knobs.PendingJSONFailure(), testcontrol.Gate(), telemetry.HeapTaintTrips.Load()-trips)
			}
			// The gate never goes back to live: a later call does no range work and gives no range.
			knobs.FailJSONAnalysis(1)
			compareJSONBehavior(t, "after the trip", jsonBehavior(f.b, func() {}))
			if jsonTainted(f) || knobs.PendingJSONFailure() != 1 || heapranges.Enabled() || telemetry.HeapTaintTrips.Load() != trips+1 {
				t.Fatalf("after the trip: %d calls before the failure, enabled %v, %d trips", knobs.PendingJSONFailure(), heapranges.Enabled(), telemetry.HeapTaintTrips.Load()-trips)
			}
		})
	}
}
