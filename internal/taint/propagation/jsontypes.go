// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"reflect"
	"sync/atomic"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

const (
	// typeWalkTypes is the number of types that 1 check of a destination type visits. A larger type has no
	// answer: code of the application may run.
	typeWalkTypes = 1024
	// typeAnswerSlots is the size of the table of answers, and typeAnswerProbes the number of entries that 1
	// type can be in.
	typeAnswerSlots  = 1024
	typeAnswerProbes = 8
)

// typeAnswers holds, for each destination type that was checked completely, the address of its type
// descriptor, with 1 in its low bit when code of the application can run. An entry is written 1 time.
var typeAnswers [typeAnswerSlots]atomic.Uintptr

// typeWalkLimit is typeWalkTypes, or a smaller value in tests.
var typeWalkLimit atomic.Int64

var (
	jsonUnmarshalerType = reflect.TypeFor[interface{ UnmarshalJSON([]byte) error }]()
	textUnmarshalerType = reflect.TypeFor[interface{ UnmarshalText([]byte) error }]()
)

// typeAddress returns the address of the type descriptor of t: the second word of the interface value.
func typeAddress(t reflect.Type) uintptr {
	return (*[2]uintptr)(unsafe.Pointer(&t))[1] //nolint:gosec // An interface value has 2 words.
}

func typeAnswerSlot(address uintptr, probe int) *atomic.Uintptr {
	// Type descriptors are aligned on 8 bytes or more.
	return &typeAnswers[(int(address>>4%typeAnswerSlots)+probe)%typeAnswerSlots]
}

// cachedAnswer returns the answer that the table has for the type at address.
func cachedAnswer(address uintptr) (answer, found bool) {
	for probe := range typeAnswerProbes {
		entry := typeAnswerSlot(address, probe).Load()
		if entry == 0 {
			return false, false
		}
		if entry&^1 == address {
			return entry&1 != 0, true
		}
	}
	return false, false
}

// cacheAnswer puts the answer for the type at address in the table, when the type has a free entry.
func cacheAnswer(address uintptr, answer bool) {
	entry := address
	if answer {
		entry |= 1
	}
	for probe := range typeAnswerProbes {
		slot := typeAnswerSlot(address, probe)
		if slot.CompareAndSwap(0, entry) || slot.Load()&^1 == address {
			return
		}
	}
}

// mayRunCode reports whether the decode of a JSON document into destination can run code of the application.
// It reads the type of destination only, never its value: another goroutine can write the maps and the slices
// of the application during the decode.
func mayRunCode(destination any) bool {
	answer, _ := destinationAnswer(destination)
	return answer
}

func destinationAnswer(destination any) (answer, cached bool) {
	t := reflect.TypeOf(destination)
	if t == nil {
		return false, false
	}
	address := typeAddress(t)
	if answer, found := cachedAnswer(address); found {
		return answer, true
	}
	answer, complete := walkDestination(t)
	if complete {
		cacheAnswer(address, answer)
	}
	return answer, false
}

// walkDestination visits the types that a decode into t can write: through pointers, arrays, slices, map keys,
// map values and struct fields. It reports that code of the application can run when it finds a type with an
// unmarshal method, or an interface type: an interface that the application filled before the decode can hold
// a value with such a method. complete is false when the walk stopped at its limit, or failed: the answer is
// then that code can run.
//
//go:noinline
func walkDestination(t reflect.Type) (answer, complete bool) {
	answer = true
	defer heapranges.Recover("json: check of the destination type")
	failJSONAnalysis()
	limit := int(typeWalkLimit.Load())
	if limit <= 0 {
		limit = typeWalkTypes
	}
	streamMethods := jsonVariant() == jsonVariantV2
	seen := map[reflect.Type]struct{}{t: {}}
	pending := []reflect.Type{t}
	add := func(next reflect.Type) {
		if _, found := seen[next]; !found {
			seen[next] = struct{}{}
			pending = append(pending, next)
		}
	}
	for len(pending) != 0 {
		if len(seen) > limit {
			return true, false
		}
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if current.Kind() == reflect.Interface ||
			current.Implements(jsonUnmarshalerType) || current.Implements(textUnmarshalerType) {
			return true, true
		}
		if current.Kind() != reflect.Pointer {
			if pointer := reflect.PointerTo(current); pointer.Implements(jsonUnmarshalerType) || pointer.Implements(textUnmarshalerType) {
				return true, true
			}
		}
		if streamMethods && hasStreamMethod(current) {
			return true, true
		}
		switch current.Kind() {
		case reflect.Pointer, reflect.Array, reflect.Slice:
			add(current.Elem())
		case reflect.Map:
			add(current.Key())
			add(current.Elem())
		case reflect.Struct:
			for i := range current.NumField() {
				add(current.Field(i).Type)
			}
		default:
		}
	}
	return false, true
}

// hasStreamMethod reports whether t, or a pointer to t, has the unmarshal method of the second implementation of
// encoding/json, which gets the decoder. The method is found by its name: the interface that has it is in a
// package that the first implementation does not have.
func hasStreamMethod(t reflect.Type) bool {
	if _, found := t.MethodByName("UnmarshalJSONFrom"); found {
		return true
	}
	if t.Kind() == reflect.Pointer {
		return false
	}
	_, found := reflect.PointerTo(t).MethodByName("UnmarshalJSONFrom")
	return found
}

func init() {
	knobs.MayRunCode = destinationAnswer
	knobs.TypeAnswers = func(destination any) int {
		address, count := typeAddress(reflect.TypeOf(destination)), 0
		for i := range typeAnswers {
			if typeAnswers[i].Load()&^1 == address {
				count++
			}
		}
		return count
	}
	knobs.FillTypeAnswers = func() func() {
		var filled []*atomic.Uintptr
		for i := range typeAnswers {
			// The address 2 is the one of no type.
			if typeAnswers[i].CompareAndSwap(0, 2) {
				filled = append(filled, &typeAnswers[i])
			}
		}
		return func() {
			for _, slot := range filled {
				slot.Store(0)
			}
		}
	}
	knobs.SetTypeWalkLimit = func(limit int) { typeWalkLimit.Store(int64(limit)) }
}
