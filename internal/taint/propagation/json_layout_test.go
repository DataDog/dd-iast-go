// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unsafe"
)

func TestJSONLayoutMatchesTheStateOfTheDecoder(t *testing.T) {
	if !supportedMinor() {
		t.Skipf("unsupported Go version %s", runtimeVersion())
	}
	decoder := reflect.TypeOf(json.Decoder{})
	_, second := decoder.FieldByName("dec")
	if want := map[bool]string{false: jsonVariantV1, true: jsonVariantV2}[second]; jsonVariant() != want {
		t.Fatalf("the implementation of encoding/json is %q, want %q", jsonVariant(), want)
	}
	layout, ok := probeJSONLayout()
	if second {
		if ok {
			t.Fatal("the layout check of the first implementation passes in a build of the second one")
		}
		return
	}
	if !ok {
		t.Fatal("the layout check of json.Decoder fails")
	}
	jsonFields = layout
	source := strings.NewReader(`{"a":1} {"b":2}`)
	reader := json.NewDecoder(source)
	var value map[string]int
	if err := reader.Decode(&value); err != nil {
		t.Fatal(err)
	}
	state := decoderStateOf(unsafe.Pointer(reader)) //nolint:gosec // The decoder stays live through the test.
	if !state.valid() || state.size != 15 || state.scanp != 7 || state.cap < state.size {
		t.Errorf("state %+v of a decoder that decoded the first of 2 documents", state)
	}
	if got := (*[2]unsafe.Pointer)(unsafe.Add(unsafe.Pointer(reader), jsonFields.r))[1]; got != unsafe.Pointer(source) { //nolint:gosec // The decoder stays live through the test.
		t.Errorf("the reader of the decoder is at %p, want %p", got, source)
	}

	layoutFailure = true
	defer func() { layoutFailure = false }()
	if _, ok := probeJSONLayout(); ok {
		t.Error("the layout check passes with a forced difference")
	}
}

func TestJSONV2LayoutMatchesTheStateOfTheDecoder(t *testing.T) {
	layout, ok := probeJSONV2Layout()
	if jsonVariant() != jsonVariantV2 {
		if ok {
			t.Fatal("the layout check of the second implementation passes in a build of the first one")
		}
		return
	}
	if !minorIn(jsonV2Minors[:]) {
		t.Skipf("unsupported Go version %s", runtimeVersion())
	}
	if !ok {
		t.Fatal("the layout check of json.Decoder and of jsontext.Decoder fails")
	}
	jsonV2Fields = layout
	source := strings.NewReader(`{"a":1} {"b":2}`)
	reader := json.NewDecoder(source)
	var value map[string]int
	if err := reader.Decode(&value); err != nil {
		t.Fatal(err)
	}
	inner := *(*unsafe.Pointer)(unsafe.Add(unsafe.Pointer(reader), layout.dec)) //nolint:gosec // The decoder stays live through the test.
	if inner == nil {
		t.Fatal("the decoder has no jsontext decoder")
	}
	state := fetchStateOf(inner)
	if !state.valid() || state.size != 15 || state.prevStart != 0 || state.prevEnd != 7 || state.base != 0 || state.cap != 64 || state.newArray() {
		t.Errorf("state %+v of a decoder that decoded the first of 2 documents", state)
	}
	if state.readerObject != unsafe.Pointer(source) || state.readerType == bytesBufferReader { //nolint:gosec // The decoder stays live through the test.
		t.Errorf("the reader of the decoder is at %p, want %p", state.readerObject, source)
	}
	// A decoder with a full buffer and no value before its unread bytes reads into a larger array.
	state.size, state.prevEnd = state.cap, 0
	if !state.newArray() {
		t.Errorf("state %+v: the rule of fetch gives no larger array", state)
	}

	layoutFailure = true
	defer func() { layoutFailure = false }()
	if _, ok := probeJSONV2Layout(); ok {
		t.Error("the layout check passes with a forced difference")
	}
}
