// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"unsafe"
)

// fmtLayout holds the offsets of the unexported fields of the fmt formatter that the wrappers read.
type fmtLayout struct {
	// printerBuf is in the printer; the other fields are in the formatter.
	printerBuf, buf, wid, prec                               uintptr
	widPresent, precPresent, minus, plus, sharp, space, zero uintptr
	// printerFmt is the offset of the formatter in the printer. intbuf is the offset of the scratch array of the
	// formatter, and intbufSize is its size.
	printerFmt, intbuf, intbufSize uintptr
}

// layoutFailure forces a layout difference, for tests.
var layoutFailure bool

// layoutProbe gives the type of the fmt printer: fmt passes its printer to a Formatter as the fmt.State.
type layoutProbe struct{ printer *reflect.Type }

func (p layoutProbe) Format(state fmt.State, _ rune) { *p.printer = reflect.TypeOf(state) }

// fieldOf returns the offset of a field, also through embedded structs, when the field has the wanted kind.
func fieldOf(structure reflect.Type, name string, kind reflect.Kind) (reflect.StructField, bool) {
	field, found := structure.FieldByName(name)
	if !found || field.Type.Kind() != kind {
		return reflect.StructField{}, false
	}
	offset := uintptr(0)
	parent := structure
	for _, index := range field.Index {
		step := parent.Field(index)
		offset += step.Offset
		parent = step.Type
	}
	field.Offset = offset
	return field, true
}

func isBytes(t reflect.Type) bool {
	return t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8
}

// probeFmtLayout finds the fields of the fmt printer and formatter with reflect. It reports false when a field
// is missing or has another type: the wrappers must then stay off.
func probeFmtLayout() (layout fmtLayout, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if layoutFailure {
		return layout, false
	}
	var printer reflect.Type
	_ = fmt.Sprint(layoutProbe{printer: &printer})
	if printer == nil || printer.Kind() != reflect.Pointer || printer.Elem().Kind() != reflect.Struct {
		return layout, false
	}
	buffer, found := fieldOf(printer.Elem(), "buf", reflect.Slice)
	if !found || !isBytes(buffer.Type) {
		return layout, false
	}
	layout.printerBuf = buffer.Offset
	formatter, found := fieldOf(printer.Elem(), "fmt", reflect.Struct)
	if !found {
		return layout, false
	}
	pointer, found := fieldOf(formatter.Type, "buf", reflect.Pointer)
	if !found || pointer.Type.Elem() != buffer.Type {
		return layout, false
	}
	layout.buf = pointer.Offset
	scratch, found := fieldOf(formatter.Type, "intbuf", reflect.Array)
	if !found || scratch.Type.Elem().Kind() != reflect.Uint8 {
		return layout, false
	}
	layout.printerFmt, layout.intbuf, layout.intbufSize = formatter.Offset, scratch.Offset, scratch.Type.Size()
	for _, field := range []struct {
		name   string
		kind   reflect.Kind
		offset *uintptr
	}{
		{"wid", reflect.Int, &layout.wid}, {"prec", reflect.Int, &layout.prec},
		{"widPresent", reflect.Bool, &layout.widPresent}, {"precPresent", reflect.Bool, &layout.precPresent},
		{"minus", reflect.Bool, &layout.minus}, {"plus", reflect.Bool, &layout.plus}, {"sharp", reflect.Bool, &layout.sharp},
		{"space", reflect.Bool, &layout.space}, {"zero", reflect.Bool, &layout.zero},
	} {
		found, ok := fieldOf(formatter.Type, field.name, field.kind)
		if !ok {
			return layout, false
		}
		*field.offset = found.Offset
	}
	return layout, true
}

// formatter reads the state of one fmt formatter through the offsets of the layout check.
type formatter struct {
	p      unsafe.Pointer
	layout *fmtLayout
}

func (f formatter) flag(offset uintptr) bool { return *(*bool)(unsafe.Add(f.p, offset)) }
func (f formatter) int(offset uintptr) int   { return *(*int)(unsafe.Add(f.p, offset)) }

func (f formatter) buffer() []byte {
	if b := *(**[]byte)(unsafe.Add(f.p, f.layout.buf)); b != nil {
		return *b
	}
	return nil
}

// bufioLayout holds the offsets of the unexported fields of bufio.Reader that the wrappers read.
type bufioLayout struct{ buf, r, w uintptr }

// sliceReaderLayout holds the offsets of the unexported fields of bytes.Reader or strings.Reader.
type sliceReaderLayout struct{ s, i uintptr }

// probeBufioLayout finds the fields of bufio.Reader with reflect. It reports false when a field is missing or
// has another type: the wrappers of bufio must then stay off.
func probeBufioLayout() (layout bufioLayout, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if layoutFailure {
		return layout, false
	}
	reader := reflect.TypeOf(bufio.Reader{})
	buffer, found := fieldOf(reader, "buf", reflect.Slice)
	if !found || !isBytes(buffer.Type) {
		return layout, false
	}
	// The wrappers do not read the inner reader. Its field is a part of the shape that they rely on.
	if _, found := fieldOf(reader, "rd", reflect.Interface); !found {
		return layout, false
	}
	read, found := fieldOf(reader, "r", reflect.Int)
	if !found {
		return layout, false
	}
	written, found := fieldOf(reader, "w", reflect.Int)
	if !found {
		return layout, false
	}
	return bufioLayout{buf: buffer.Offset, r: read.Offset, w: written.Offset}, true
}

// probeSliceReaderLayout finds the content, which has the given kind, and the read offset of a bytes.Reader or
// a strings.Reader.
func probeSliceReaderLayout(reader reflect.Type, kind reflect.Kind) (layout sliceReaderLayout, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if layoutFailure {
		return layout, false
	}
	content, found := fieldOf(reader, "s", kind)
	if !found || (kind == reflect.Slice && !isBytes(content.Type)) {
		return layout, false
	}
	index, found := fieldOf(reader, "i", reflect.Int64)
	if !found {
		return layout, false
	}
	return sliceReaderLayout{s: content.Offset, i: index.Offset}, true
}

func probeBytesReaderLayout() (sliceReaderLayout, bool) {
	return probeSliceReaderLayout(reflect.TypeOf(bytes.Reader{}), reflect.Slice)
}

func probeStringsReaderLayout() (sliceReaderLayout, bool) {
	return probeSliceReaderLayout(reflect.TypeOf(strings.Reader{}), reflect.String)
}

// jsonLayout holds the offsets of the unexported fields that the JSON wrappers read: r, buf and scanp of
// json.Decoder, and data and off of its decode state.
type jsonLayout struct{ r, buf, scanp, data, off uintptr }

// The implementations of encoding/json. Each one has its own hooks.
const (
	jsonVariantUnknown = ""
	jsonVariantV1      = "v1"
	jsonVariantV2      = "v2"
)

// jsonVariant finds the implementation of encoding/json in this build from the fields of json.Decoder: the
// first implementation has its read buffer, the second one has a decoder of the jsontext package.
func jsonVariant() string {
	decoder := reflect.TypeOf(json.Decoder{})
	if _, found := fieldOf(decoder, "dec", reflect.Pointer); found {
		return jsonVariantV2
	}
	if buffer, found := fieldOf(decoder, "buf", reflect.Slice); found && isBytes(buffer.Type) {
		return jsonVariantV1
	}
	return jsonVariantUnknown
}

// probeJSONLayout finds the fields of json.Decoder and of its decode state with reflect. It reports false when
// the build has another implementation of encoding/json, or when a field is missing or has another type: the
// wrappers must then stay off.
func probeJSONLayout() (layout jsonLayout, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if layoutFailure || jsonVariant() != jsonVariantV1 {
		return layout, false
	}
	decoder := reflect.TypeOf(json.Decoder{})
	reader, found := fieldOf(decoder, "r", reflect.Interface)
	if !found {
		return layout, false
	}
	buffer, found := fieldOf(decoder, "buf", reflect.Slice)
	if !found || !isBytes(buffer.Type) {
		return layout, false
	}
	scanned, found := fieldOf(decoder, "scanp", reflect.Int)
	if !found {
		return layout, false
	}
	state, found := fieldOf(decoder, "d", reflect.Struct)
	if !found {
		return layout, false
	}
	data, found := fieldOf(state.Type, "data", reflect.Slice)
	if !found || !isBytes(data.Type) {
		return layout, false
	}
	offset, found := fieldOf(state.Type, "off", reflect.Int)
	if !found {
		return layout, false
	}
	return jsonLayout{r: reader.Offset, buf: buffer.Offset, scanp: scanned.Offset, data: data.Offset, off: offset.Offset}, true
}

// jsonV2Layout holds the offsets of the unexported fields that the wrappers of the second implementation of
// encoding/json read: dec of json.Decoder, and buf, prevStart, prevEnd, baseOffset and rd of the decoder of
// the jsontext package.
type jsonV2Layout struct{ dec, buf, prevStart, prevEnd, baseOffset, rd uintptr }

// probeJSONV2Layout finds the fields of json.Decoder and of the jsontext decoder with reflect. It reports false
// when the build has another implementation of encoding/json, or when a field is missing, has another type, or
// when the state of the jsontext decoder does not start at the address of the decoder: the wrappers must then
// stay off.
func probeJSONV2Layout() (layout jsonV2Layout, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if layoutFailure || jsonVariant() != jsonVariantV2 {
		return layout, false
	}
	inner, found := fieldOf(reflect.TypeOf(json.Decoder{}), "dec", reflect.Pointer)
	if !found || inner.Type.Elem().Kind() != reflect.Struct {
		return layout, false
	}
	// The hooks get a pointer to the decoder, or to its state: the wrappers compare the 2 addresses.
	state, found := fieldOf(inner.Type.Elem(), "s", reflect.Struct)
	if !found || state.Offset != 0 {
		return layout, false
	}
	buffer, found := fieldOf(state.Type, "buf", reflect.Slice)
	if !found || !isBytes(buffer.Type) {
		return layout, false
	}
	reader, found := fieldOf(state.Type, "rd", reflect.Interface)
	if !found {
		return layout, false
	}
	layout = jsonV2Layout{dec: inner.Offset, buf: buffer.Offset, rd: reader.Offset}
	for _, field := range []struct {
		name   string
		kind   reflect.Kind
		offset *uintptr
	}{
		{"prevStart", reflect.Int, &layout.prevStart}, {"prevEnd", reflect.Int, &layout.prevEnd},
		{"baseOffset", reflect.Int64, &layout.baseOffset},
	} {
		found, ok := fieldOf(state.Type, field.name, field.kind)
		if !ok {
			return layout, false
		}
		*field.offset = found.Offset
	}
	return layout, true
}
