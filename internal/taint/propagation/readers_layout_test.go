// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
	"unsafe"
)

func TestReaderLayoutsMatchTheStateOfTheReaders(t *testing.T) {
	if !supportedMinor() {
		t.Skipf("unsupported Go version %s", runtimeVersion())
	}
	var ok bool
	if bufioFields, ok = probeBufioLayout(); !ok {
		t.Fatal("the layout check of bufio.Reader fails")
	}
	if bytesReaderFields, ok = probeBytesReaderLayout(); !ok {
		t.Fatal("the layout check of bytes.Reader fails")
	}
	if stringsReaderFields, ok = probeStringsReaderLayout(); !ok {
		t.Fatal("the layout check of strings.Reader fails")
	}
	const text = "a text of thirty-two bytes, or so"
	buffered := bufio.NewReaderSize(strings.NewReader(text), 16)
	var p [5]byte
	if n, err := buffered.Read(p[:]); n != len(p) || err != nil {
		t.Fatal(n, err)
	}
	peeked, _ := buffered.Peek(1)
	state := bufioStateOf(unsafe.Pointer(buffered)) //nolint:gosec // The reader stays live through the test.
	if state.size != buffered.Size() || state.r != len(p) || state.w-state.r != buffered.Buffered() || !state.valid() ||
		unsafe.Add(state.buf, state.r) != bytesData(peeked) {
		t.Errorf("state %+v of a reader with %d of %d bytes", state, buffered.Buffered(), buffered.Size())
	}

	raw := []byte(text)
	fromBytes := bytes.NewReader(raw)
	fromString := strings.NewReader(text)
	for _, reader := range []struct {
		name    string
		read    func([]byte) (int, error)
		wanted  unsafe.Pointer
		address unsafe.Pointer
	}{
		{name: "bytes.Reader", read: fromBytes.Read, wanted: bytesData(raw), address: unsafe.Pointer(fromBytes)},       //nolint:gosec // The reader stays live through the test.
		{name: "strings.Reader", read: fromString.Read, wanted: stringData(text), address: unsafe.Pointer(fromString)}, //nolint:gosec // The reader stays live through the test.
	} {
		if n, err := reader.read(p[:]); n != len(p) || err != nil {
			t.Fatal(n, err)
		}
		layout, offset := &bytesReaderFields, BytesReaderOffset
		if reader.name == "strings.Reader" {
			layout, offset = &stringsReaderFields, StringsReaderOffset
		}
		source := *(*content)(unsafe.Add(reader.address, layout.s))
		if source.data != reader.wanted || source.size != len(text) || offset(reader.address) != int64(len(p)) {
			t.Errorf("%s: content %+v at the offset %d", reader.name, source, offset(reader.address))
		}
	}

	layoutFailure = true
	defer func() { layoutFailure = false }()
	if _, ok := probeBufioLayout(); ok {
		t.Error("the layout check of bufio.Reader passes with a forced failure")
	}
	if _, ok := probeBytesReaderLayout(); ok {
		t.Error("the layout check of bytes.Reader passes with a forced failure")
	}
}
