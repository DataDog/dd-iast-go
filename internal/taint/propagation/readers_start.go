// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"bufio"
	"bytes"
	"strings"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/instrumentation"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

// readerPackage is the set of reader wrappers of 1 standard library package.
type readerPackage struct {
	// name starts the log line that says that the wrappers are off.
	name string
	// hookPoints is the number of functions of the package that the rules hook.
	hookPoints uint64
	woven      *bool
	on         *atomic.Bool
	// layout finds the fields that the wrappers read, and reports false when they changed.
	layout func() bool
	// fields names the type of the layout check in the log line.
	fields string
	// selfTest returns the name of the first hook that does not work, or "".
	selfTest func() string
}

var readerPackages = [...]readerPackage{
	{name: "bufio", hookPoints: 3, woven: &bufioWoven, on: &bufioOn, fields: "bufio.Reader", selfTest: probeBufio, layout: func() (ok bool) {
		bufioFields, ok = probeBufioLayout()
		return ok
	}},
	{name: "bytes.Reader", hookPoints: 2, woven: &bytesReaderWoven, on: &bytesReaderOn, fields: "bytes.Reader", selfTest: probeBytesReader, layout: func() (ok bool) {
		bytesReaderFields, ok = probeBytesReaderLayout()
		return ok
	}},
	{name: "strings.Reader", hookPoints: 2, woven: &stringsReaderWoven, on: &stringsReaderOn, fields: "strings.Reader", selfTest: probeStringsReader, layout: func() (ok bool) {
		stringsReaderFields, ok = probeStringsReaderLayout()
		return ok
	}},
}

func init() {
	for _, pkg := range readerPackages {
		if *pkg.woven {
			telemetry.InstrumentedPropagation.Add(pkg.hookPoints)
		}
		knobs.ReaderHookPoints += pkg.hookPoints
	}
	startReaders()
}

// startReaders turns the reader wrappers of each package on when the Go version is a supported one, the fields
// of the reader type are the expected ones, and the self-test of the package passes.
func startReaders() {
	for _, pkg := range readerPackages {
		pkg.on.Store(false)
	}
	setReaderReady()
	if !heapranges.Enabled() {
		return
	}
	for _, pkg := range readerPackages {
		if !*pkg.woven {
			continue
		}
		reason := ""
		switch {
		case !supportedMinor():
			reason = "unsupported Go version " + goVersion()
		case !pkg.layout():
			reason = "the fields of " + pkg.fields + " changed"
		default:
			pkg.on.Store(true)
			setReaderReady()
			if hook := pkg.selfTest(); hook != "" {
				pkg.on.Store(false)
				reason = "self-test: the hook of " + hook + " does not work"
			}
		}
		if reason != "" {
			telemetry.HeapTaintProbeFailures.Add(1)
			instrumentation.Instance.Logger().Warn("%s taint propagation disabled: %s", pkg.name, reason)
		}
	}
	setReaderReady()
}

const (
	// probeSize is the size of the value of the reader self-tests, and probeBuffer the size of each destination.
	probeSize   = 128
	probeBuffer = 64
	// The value has 2 labelled parts, and 1 line end after them.
	probeFirst, probeFirstEnd   = 8, 24
	probeSecond, probeSecondEnd = 30, 36
	probeLineEnd                = 40
)

// probeKept keeps the memory of a reader self-test on the heap: a range is on heap memory only.
var probeKept [][]byte

// readerProbeValue returns the value of a reader self-test, and a function that removes every range of the self-test.
func readerProbeValue() (value []byte, done func(), ok bool) {
	value = make([]byte, probeSize)
	for i := range value {
		value[i] = 'a' + byte(i%26)
	}
	value[probeLineEnd] = '\n'
	probeKept = append(probeKept[:0], value)
	done = func() {
		for _, memory := range probeKept {
			heapranges.Clear(bytesData(memory), uintptr(len(memory)))
		}
		probeKept = nil
	}
	ok = heapranges.Set(unsafe.Add(bytesData(value), probeFirst), probeFirstEnd-probeFirst, probeOrigin, heapranges.Immutable) &&
		heapranges.Set(unsafe.Add(bytesData(value), probeSecond), probeSecondEnd-probeSecond, probeOrigin, heapranges.Immutable)
	return value, done, ok
}

// probeDestination returns a destination of the self-test that is on the heap.
func probeDestination() []byte {
	destination := make([]byte, probeBuffer)
	probeKept = append(probeKept, destination)
	return destination
}

func coveredBytes(b []byte, from, to int) bool {
	return covered(unsafe.String(unsafe.SliceData(b), len(b)), from, to) //nolint:gosec // The slice stays live through the call.
}

// probeSliceReader checks the hooks of Read and ReadAt of a bytes.Reader or a strings.Reader. It returns "Read",
// "ReadAt", or "" when both work.
func probeSliceReader(read func(p []byte) (int, error), readAt func(p []byte, off int64) (int, error)) string {
	destination := probeDestination()
	if n, _ := read(destination[:32]); n != 32 || !coveredBytes(destination[:32], probeFirst, probeFirstEnd) {
		return "Read"
	}
	destination = probeDestination()
	if n, _ := readAt(destination[:28], 4); n != 28 || !coveredBytes(destination[:28], probeFirst-4, probeFirstEnd-4) {
		return "ReadAt"
	}
	return ""
}

func probeBytesReader() (hook string) {
	defer func() {
		if recover() != nil {
			hook = "bytes.Reader (panic)"
		}
	}()
	value, done, ok := readerProbeValue()
	defer done()
	if !ok {
		return "bytes.Reader (label)"
	}
	reader := bytes.NewReader(value)
	if method := probeSliceReader(reader.Read, reader.ReadAt); method != "" {
		return "(*bytes.Reader)." + method
	}
	for _, name := range [...]string{"(*bytes.Reader).Read", "(*bytes.Reader).ReadAt"} {
		if probeFailure == name {
			return name
		}
	}
	return ""
}

func probeStringsReader() (hook string) {
	defer func() {
		if recover() != nil {
			hook = "strings.Reader (panic)"
		}
	}()
	value, done, ok := readerProbeValue()
	defer done()
	if !ok {
		return "strings.Reader (label)"
	}
	reader := strings.NewReader(unsafe.String(unsafe.SliceData(value), len(value))) //nolint:gosec // The value stays live through the self-test.
	if method := probeSliceReader(reader.Read, reader.ReadAt); method != "" {
		return "(*strings.Reader)." + method
	}
	for _, name := range [...]string{"(*strings.Reader).Read", "(*strings.Reader).ReadAt"} {
		if probeFailure == name {
			return name
		}
	}
	return ""
}

// probeBufio checks each bufio hook on a value that the inner reader gives with its ranges. It returns the name
// of the first hook that does not work, or "" when all work.
func probeBufio() (hook string) {
	defer func() {
		if recover() != nil {
			hook = "bufio (panic)"
		}
	}()
	value, done, ok := readerProbeValue()
	defer done()
	if !ok {
		return "bufio (label)"
	}
	reader := bufio.NewReaderSize(&probeReader{value: value}, probeBuffer)
	destination := probeDestination()
	// The first read fills the buffer with the first half of the value.
	const first, read = 4, 14
	if n, _ := reader.Read(destination[:first]); n != first {
		return "bufio (read)"
	}
	// The next unread byte is the fifth byte of the buffer: the self-test clears all the buffer when it ends.
	if next, _ := reader.Peek(1); len(next) == 1 {
		probeKept = append(probeKept, unsafe.Slice((*byte)(unsafe.Add(bytesData(next), -first)), probeBuffer)) //nolint:gosec // The slice is the buffer of the reader.
	}
	n, _ := reader.Read(destination[first:read])
	if probeFailure == "(*bufio.Reader).Read" || n != read-first || !coveredBytes(destination[:read], probeFirst, read) {
		return "(*bufio.Reader).Read"
	}
	// The buffer has 50 unread bytes: a longer peek moves them to its start.
	peeked, _ := reader.Peek(probeBuffer - first)
	if probeFailure == "(*bufio.Reader).fill" || len(peeked) != probeBuffer-first || !coveredBytes(peeked, probeSecond-read, probeSecondEnd-read) || !coveredBytes(peeked, 0, probeFirstEnd-read) {
		return "(*bufio.Reader).fill"
	}
	line, _ := reader.ReadBytes('\n')
	probeKept = append(probeKept, line)
	if probeFailure == "(*bufio.Reader).ReadBytes" || len(line) != probeLineEnd-read+1 || !coveredBytes(line, probeSecond-read, probeSecondEnd-read) {
		return "(*bufio.Reader).ReadBytes"
	}
	return ""
}
