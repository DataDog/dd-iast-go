// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bufio"
	"bytes"
	"errors"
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

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

var updateReaderBehavior = flag.Bool("update-reader-behavior", false, "write the reader behavior golden; the build must not be instrumented")

var errBehavior = errors.New("the inner reader failed")

// behaviorSource is an inner reader that follows a script, 1 step for each Read. It writes each call in the
// table, and labels the bytes that it gives when it has a label.
type behaviorSource struct {
	data  []byte
	label heapranges.Origin
	// steps has 1 word for each Read: a number is the largest count to give ("0" gives no byte and no error),
	// "all" fills the destination, "fail" gives 2 bytes with an error, "panic" panics, "negative" and "over" give a
	// count that breaks the contract of io.Reader. The last step repeats.
	steps []string
	calls *strings.Builder
}

func (s *behaviorSource) Read(p []byte) (n int, err error) {
	step := s.steps[0]
	if len(s.steps) > 1 {
		s.steps = s.steps[1:]
	}
	defer func() { fmt.Fprintf(s.calls, " %s(%d)=%d,%v", step, len(p), n, err) }()
	limit := len(p)
	switch step {
	case "panic":
		panic("the inner reader panics")
	case "negative":
		return -1, nil
	case "over":
		return len(p) + 1, nil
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
			heapranges.SetLabel(bytesData(p), uintptr(n), s.label, heapranges.Exposed)
		}
	}
	return n, err
}

// behaviorText is the content of the readers of the table: lines of several lengths, 1 of them longer than
// the buffers.
func behaviorText() []byte {
	return []byte("first line\nsecond\r\n\nfourth line, which is longer than a buffer of sixteen bytes\nlast é line with no end")
}

// readerBehavior runs each script of operations on each reader, and returns 1 line for each operation: its
// results, and the calls of the inner reader that it made. label is the label of the bytes that the inner
// readers give, and content gives the content of the bytes.Reader and of the strings.Reader. pace runs after
// each script.
func readerBehavior(label heapranges.Origin, content string, pace func()) string {
	var lines strings.Builder
	// The destination is used again by each operation: it has the bytes, and the ranges, of the operation before.
	destination := make([]byte, 96)
	kept = append(kept, destination)
	operations := func(name string, script []string, run func(op string, arg int) string) {
		for _, step := range script {
			op, value, _ := strings.Cut(step, ":")
			arg, _ := strconv.Atoi(value)
			result := func() (result string) {
				defer func() {
					if value := recover(); value != nil {
						result = fmt.Sprintf("panic: %v", value)
					}
				}()
				return run(op, arg)
			}()
			fmt.Fprintf(&lines, "%s\t%s\t%s\n", name, step, result)
		}
	}

	scripts := [][]string{
		{"read:4", "read:4", "peek:9", "read:20", "read:64", "byte", "unbyte", "rune", "unrune", "line", "line", "line", "line", "line", "line", "read:8"},
		{"peek:3", "slice", "bytes", "read:1", "bytes", "bytes", "bytes", "bytes", "read:5"},
		{"read:64", "read:64", "discard:7", "read:3", "writeto", "read:3", "byte", "peek:1"},
		{"read:5", "reset", "read:5", "peek:40", "bytes", "read:0", "buffered"},
	}
	sources := [][]string{{"all"}, {"3"}, {"7", "0", "0", "5"}, {"20", "fail", "all"}, {"6", "panic", "all"}, {"6", "negative", "all"}, {"6", "over", "all"}}
	for _, size := range []int{16, 64} {
		for i, script := range scripts {
			for _, steps := range sources {
				var calls strings.Builder
				source := func() *behaviorSource {
					return &behaviorSource{data: behaviorText(), label: label, steps: steps, calls: &calls}
				}
				reader := bufio.NewReaderSize(source(), size)
				name := fmt.Sprintf("bufio %d, script %d, inner %s", size, i, strings.Join(steps, " "))
				operations(name, script, func(op string, arg int) string {
					calls.Reset()
					var result string
					switch op {
					case "read":
						n, err := reader.Read(destination[:arg])
						result = fmt.Sprintf("%d %q %v", n, destination[:max(n, 0)], err)
					case "peek":
						peeked, err := reader.Peek(arg)
						result = fmt.Sprintf("%q %v", peeked, err)
					case "byte":
						value, err := reader.ReadByte()
						result = fmt.Sprintf("%q %v", value, err)
					case "unbyte":
						result = fmt.Sprint(reader.UnreadByte())
					case "rune":
						value, width, err := reader.ReadRune()
						result = fmt.Sprintf("%q %d %v", value, width, err)
					case "unrune":
						result = fmt.Sprint(reader.UnreadRune())
					case "line":
						line, prefix, err := reader.ReadLine()
						result = fmt.Sprintf("%q %v %v", line, prefix, err)
					case "slice":
						line, err := reader.ReadSlice('\n')
						result = fmt.Sprintf("%q %v", line, err)
					case "bytes":
						line, err := reader.ReadBytes('\n')
						result = fmt.Sprintf("%q %v", line, err)
					case "discard":
						n, err := reader.Discard(arg)
						result = fmt.Sprintf("%d %v", n, err)
					case "writeto":
						var written bytes.Buffer
						n, err := reader.WriteTo(&written)
						result = fmt.Sprintf("%d %q %v", n, written.Bytes(), err)
					case "reset":
						reader.Reset(source())
					case "buffered":
						result = fmt.Sprintf("%d of %d", reader.Buffered(), reader.Size())
					}
					return result + "\tinner:" + calls.String()
				})
				pace()
			}
		}
	}

	type sliceReader interface {
		io.Reader
		io.ReaderAt
		io.Seeker
		Len() int
	}
	script := []string{"read:4", "read:0", "at:3", "read:7", "at:-1", "at:1000", "at:" + strconv.Itoa(len(content)-2), "seek:2", "read:96", "read:1", "at:0"}
	for _, reader := range []struct {
		name string
		open func() sliceReader
	}{
		{"bytes.Reader", func() sliceReader {
			copied := []byte(content)
			kept = append(kept, copied)
			return bytes.NewReader(copied)
		}},
		{"strings.Reader", func() sliceReader { return strings.NewReader(content) }},
	} {
		opened := reader.open()
		operations(reader.name, script, func(op string, arg int) string {
			switch op {
			case "read":
				n, err := opened.Read(destination[:arg])
				return fmt.Sprintf("%d %q %v, %d left", n, destination[:n], err, opened.Len())
			case "at":
				n, err := opened.ReadAt(destination[:8], int64(arg))
				return fmt.Sprintf("%d %q %v, %d left", n, destination[:n], err, opened.Len())
			default:
				position, err := opened.Seek(int64(arg), io.SeekStart)
				return fmt.Sprintf("%d %v", position, err)
			}
		})
	}
	// A nil reader: the original function decides if it reads its receiver. ReadAt gives its error for a negative
	// offset before that, and the other calls panic.
	var (
		noBuffered *bufio.Reader
		noBytes    *bytes.Reader
		noString   *strings.Reader
	)
	nilCalls := []string{"bytes.ReadAt:-1", "strings.ReadAt:-1", "bytes.ReadAt:0", "strings.ReadAt:0", "bytes.Read", "strings.Read", "bufio.Read", "bufio.ReadBytes", "bufio.Peek"}
	operations("nil reader", nilCalls, func(op string, arg int) string {
		var n int
		var err error
		switch op {
		case "bytes.ReadAt":
			n, err = noBytes.ReadAt(destination[:8], int64(arg))
		case "strings.ReadAt":
			n, err = noString.ReadAt(destination[:8], int64(arg))
		case "bytes.Read":
			n, err = noBytes.Read(destination[:8])
		case "strings.Read":
			n, err = noString.Read(destination[:8])
		case "bufio.Read":
			n, err = noBuffered.Read(destination[:8])
		case "bufio.ReadBytes":
			var line []byte
			line, err = noBuffered.ReadBytes('\n')
			n = len(line)
		default:
			var peeked []byte
			peeked, err = noBuffered.Peek(1)
			n = len(peeked)
		}
		return fmt.Sprintf("%d %v", n, err)
	})
	return lines.String()
}

// TestReaderWrappersKeepBehavior compares the results of the readers of bufio, bytes and strings, the errors,
// the panics and the calls of the inner reader, with a table that a build with no instrumentation made. In an
// instrumented build the bytes are tainted, so each wrapper does its range work. The table is also the same
// when a start check turned the wrappers off.
func TestReaderWrappersKeepBehavior(t *testing.T) {
	path := filepath.Join("testdata", "reader-behavior.golden")
	compare := func(when, got string) {
		t.Helper()
		want, err := os.ReadFile(path) //nolint:gosec // The path is a fixed test input.
		if err != nil {
			t.Fatal(err)
		}
		if lines := strings.Count(got, "\n"); lines < 500 {
			t.Fatalf("%s: the table has %d lines", when, lines)
		}
		wanted := strings.Split(string(want), "\n")
		for i, line := range strings.Split(got, "\n") {
			if i >= len(wanted) || line != wanted[i] {
				t.Fatalf("%s: line %d: %s\nwant: %s", when, i+1, line, strings.Join(wanted[min(i, len(wanted)):min(i+1, len(wanted))], ""))
			}
		}
	}
	const content = "a\"é\n\x00😀z"
	if !build.Instrumented() {
		got := readerBehavior(0, content, func() {})
		if *updateReaderBehavior {
			if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		compare("no instrumentation", got)
		return
	}
	const (
		layout = " taint propagation disabled: the fields of "
		minor  = " taint propagation disabled: unsupported Go version go1.25.0"
	)
	if !runChild(t) {
		// Each of the 3 packages logs each failure 1 time.
		for _, logged := range []string{layout, minor} {
			if count := strings.Count(childOutput, logged); count != 3 {
				t.Fatalf("the child logged %q %d times:\n%s", logged, count, childOutput)
			}
		}
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	f, finish := newFixture(t)
	defer func() { finish() }()
	if f.value != content {
		t.Fatal("the content is not the value of the fixture")
	}
	// tainted reports whether the wrappers give ranges: for a copy of the buffer of bufio, and for the 2 readers.
	tainted := func() bool {
		p := make([]byte, 32)
		kept = append(kept, p)
		var calls strings.Builder
		source := &behaviorSource{data: behaviorText(), label: f.b, steps: []string{"all"}, calls: &calls}
		if n, _ := bufio.NewReaderSize(source, 64).Read(p[:6]); n != 6 || f.mask(bytesText(p[:6])) != "BBBBBB" {
			return false
		}
		if n, _ := strings.NewReader(f.value).Read(p[:4]); n != 4 || f.mask(bytesText(p[:4])) != "AAAA" {
			return false
		}
		copied := []byte(f.last)
		kept = append(kept, copied)
		n, _ := bytes.NewReader(copied).ReadAt(p[:5], 0)
		return n == 5 && f.mask(bytesText(p[:5])) == "BBBBB"
	}
	allReady := func() bool {
		bufio, bytes, strings := knobs.ReadersReady()
		return bufio && bytes && strings
	}
	if !allReady() || !tainted() {
		t.Fatal("the reader wrappers do not work before the checks")
	}
	// The runtime gets the records of its labels from a worker that runs each 10 ms, and it drops a label when
	// it has no record. The table writes labels faster than that: each script waits for the worker, so that
	// every wrapper does its range work.
	pace := func() { time.Sleep(12 * time.Millisecond) }
	dropped := heapranges.DroppedWrites()
	compare("wrappers on", readerBehavior(f.b, f.value, pace))
	if got := heapranges.DroppedWrites() - dropped; got != 0 {
		t.Fatalf("the runtime dropped %d labels of the table", got)
	}
	for _, failure := range []string{"layout", "minor"} {
		failures := telemetry.HeapTaintProbeFailures.Load()
		knobs.RestartReaders(failure)
		if bufio, bytes, strings := knobs.ReadersReady(); bufio || bytes || strings || telemetry.HeapTaintProbeFailures.Load() != failures+3 {
			t.Fatalf("%s: wrappers on: %v %v %v, %d failures counted", failure, bufio, bytes, strings, telemetry.HeapTaintProbeFailures.Load()-failures)
		}
		if tainted() {
			t.Fatalf("%s: the wrappers still give ranges", failure)
		}
		compare("wrappers off: "+failure, readerBehavior(f.b, f.value, pace))
	}
	// The tables used the memory that a request has for the copies of its writable bytes: a label of that
	// request on writable memory now has the unknown origin. The last check uses a new request.
	finish()
	f, finish = newFixture(t)
	if !restartReaders() || !tainted() {
		t.Fatal("the reader wrappers do not work after a start with no failure")
	}
}

// restartReaders runs the start checks of the reader wrappers with no forced failure, and reports whether all
// the wrappers are on. The self-tests need a free record for each label: the runtime frees the records of the
// values of the test some time after a garbage collection, so the start runs again until it passes.
func restartReaders() bool {
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		knobs.RestartReaders("")
		if bufio, bytes, strings := knobs.ReadersReady(); bufio && bytes && strings {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		runtime.GC()
	}
}

// TestReaderSelfTestFindsAMissingHook checks that the self-test of each package names the hook that does not
// work, and turns off only the wrappers of that package.
func TestReaderSelfTestFindsAMissingHook(t *testing.T) {
	hooks := []string{
		"(*bufio.Reader).fill", "(*bufio.Reader).Read", "(*bufio.Reader).ReadBytes",
		"(*bytes.Reader).Read", "(*bytes.Reader).ReadAt", "(*strings.Reader).Read", "(*strings.Reader).ReadAt",
	}
	if !runChild(t) {
		for _, hook := range hooks {
			if logged := " taint propagation disabled: self-test: the hook of " + hook + " does not work"; strings.Count(childOutput, logged) != 1 {
				t.Errorf("the child logged %q %d times:\n%s", logged, strings.Count(childOutput, logged), childOutput)
			}
		}
		return
	}
	for _, hook := range hooks {
		knobs.RestartReaders(hook)
		bufio, bytes, strings := knobs.ReadersReady()
		on := map[string]bool{"bufio": bufio, "bytes": bytes, "strings": strings}
		for pkg, ready := range on {
			if failed := hook[2:2+len(pkg)] == pkg; ready == failed {
				t.Errorf("a failed self-test of %s: the wrappers of %s are on: %v", hook, pkg, ready)
			}
		}
	}
	if !restartReaders() {
		t.Fatal("the self-tests fail with no forced failure")
	}
}
