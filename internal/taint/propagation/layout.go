// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"fmt"
	"reflect"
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
