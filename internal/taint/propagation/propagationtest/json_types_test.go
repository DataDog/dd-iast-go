// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

type (
	jsonMethod  struct{ Text string }
	textMethod  string
	valueMethod struct{ Text string }
	// withMethodInside reaches a type with a method only through its own type.
	withMethodInside struct {
		Next *withMethodInside
		Leaf []jsonMethod
	}
	plainTree struct {
		Name     string
		Count    [4]int
		Children []plainTree
		ByName   map[string]*plainTree
		Next     *plainTree
	}
	wide struct {
		A int8
		B int16
		C int32
		D int64
		E uint8
		F uint16
		G float32
		H float64
	}
)

func (*jsonMethod) UnmarshalJSON([]byte) error { return nil }
func (*textMethod) UnmarshalText([]byte) error { return nil }
func (valueMethod) UnmarshalJSON([]byte) error { return nil }

// moreDestinationTypeChecks has the checks for the second implementation of encoding/json, in a build that has it.
var moreDestinationTypeChecks func(t *testing.T)

// TestDestinationTypeCheck checks the answer of the type check of a JSON destination, its table of answers,
// and its effect on the buffer of a decoder.
func TestDestinationTypeCheck(t *testing.T) {
	// A new process has an empty table of answers.
	if !runChild(t) {
		return
	}
	for _, check := range []struct {
		name        string
		destination any
		mayRunCode  bool
	}{
		{"struct of plain fields", new(jsonDocument), false},
		{"recursive plain type", new(plainTree), false},
		{"map of strings", new(map[string]string), false},
		{"slice of numbers", new([]float64), false},
		{"JSON method on a pointer receiver", new(jsonMethod), true},
		{"JSON method on a value receiver", new(valueMethod), true},
		{"text method on a pointer receiver", new(textMethod), true},
		{"method on a field", new(struct{ Field jsonMethod }), true},
		{"method on a map key", new(map[textMethod]int), true},
		{"method on a map value", new(map[string]valueMethod), true},
		{"method in a recursive type", new(withMethodInside), true},
		{"method behind 2 pointers", new(**jsonMethod), true},
		{"method on an array element", new([2]textMethod), true},
		{"interface", new(any), true},
		{"interface behind a pointer", new(struct{ Field *any }), true},
		{"interface in a slice", new([]any), true},
		{"interface in a map value", new(map[string]any), true},
		{"interface with methods", new(struct{ Field fmt.Stringer }), true},
		{"no destination", nil, false},
	} {
		answer, cached := knobs.MayRunCode(check.destination)
		if answer != check.mayRunCode || cached {
			t.Errorf("%s: first answer %v (from the table: %v), want %v", check.name, answer, cached, check.mayRunCode)
		}
		answer, cached = knobs.MayRunCode(check.destination)
		if answer != check.mayRunCode || cached != (check.destination != nil) {
			t.Errorf("%s: second answer %v (from the table: %v), want %v", check.name, answer, cached, check.mayRunCode)
		}
		if check.destination != nil && knobs.TypeAnswers(check.destination) != 1 {
			t.Errorf("%s: the table has %d entries for the type", check.name, knobs.TypeAnswers(check.destination))
		}
	}

	t.Run("concurrent lookups", func(t *testing.T) {
		type fresh struct{ Field map[string][]*plainTree }
		var group sync.WaitGroup
		answers := make([]bool, 32)
		for i := range answers {
			group.Go(func() { answers[i], _ = knobs.MayRunCode(new(fresh)) })
		}
		group.Wait()
		for i, answer := range answers {
			if answer {
				t.Errorf("lookup %d: code can run in a plain type", i)
			}
		}
		if entries := knobs.TypeAnswers(new(fresh)); entries != 1 {
			t.Errorf("the table has %d entries for the type", entries)
		}
	})

	t.Run("full table", func(t *testing.T) {
		type plain struct{ Field []string }
		type method struct{ Field []jsonMethod }
		restore := knobs.FillTypeAnswers()
		for range 2 {
			for destination, want := range map[any]bool{new(plain): false, new(method): true} {
				if answer, cached := knobs.MayRunCode(destination); answer != want || cached || knobs.TypeAnswers(destination) != 0 {
					t.Errorf("%T: answer %v, from the table: %v, %d entries", destination, answer, cached, knobs.TypeAnswers(destination))
				}
			}
		}
		restore()
		_, _ = knobs.MayRunCode(new(plain))
		if answer, cached := knobs.MayRunCode(new(plain)); answer || !cached {
			t.Errorf("after the table has room again: answer %v, from the table: %v", answer, cached)
		}
	})

	t.Run("walk that stops at its bound", func(t *testing.T) {
		knobs.SetTypeWalkLimit(4)
		defer knobs.SetTypeWalkLimit(0)
		for range 2 {
			if answer, cached := knobs.MayRunCode(new(wide)); !answer || cached || knobs.TypeAnswers(new(wide)) != 0 {
				t.Errorf("a type larger than the bound: answer %v, from the table: %v, %d entries", answer, cached, knobs.TypeAnswers(new(wide)))
			}
		}
		// A type that the walk reads completely has its answer.
		if answer, cached := knobs.MayRunCode(new(struct{ A, B int })); answer || cached {
			t.Errorf("a type smaller than the bound: answer %v, from the table: %v", answer, cached)
		}
		knobs.SetTypeWalkLimit(0)
		if answer, cached := knobs.MayRunCode(new(wide)); answer || cached {
			t.Errorf("with the default bound: answer %v, from the table: %v", answer, cached)
		}
	})

	if moreDestinationTypeChecks != nil {
		moreDestinationTypeChecks(t)
	}
	bothTrustRules(t, func(c *readerCase) {
		requireJSONHooks(t)
		const name = "request-value"
		document := `{"name":"` + name + `","extra":null}`

		c.run("plain destination", func(t *testing.T) {
			var value jsonDocument
			if err := json.NewDecoder(&bodyReader{data: []byte(document), label: c.b}).Decode(&value); err != nil || value.Name != name {
				t.Fatalf("decoded %+v: %v", value, err)
			}
			// Only the decoder writes its buffer: both trust rules accept the labels.
			c.expectString("value", value.Name, repeat("B", len(name)))
		})

		c.run("destination with an interface", func(t *testing.T) {
			var value struct {
				Name  string `json:"name"`
				Extra any    `json:"extra"`
			}
			if err := json.NewDecoder(&bodyReader{data: []byte(document), label: c.b}).Decode(&value); err != nil || value.Name != name {
				t.Fatalf("decoded %+v: %v", value, err)
			}
			// Code of the application can get a part of the buffer: its labels are on writable memory.
			c.expectString("value", value.Name, c.trusted(len(name), "."))
		})

		c.run("destination with a method", func(t *testing.T) {
			var value struct {
				Name string     `json:"name"`
				Skip jsonMethod `json:"extra"`
			}
			if err := json.NewDecoder(&bodyReader{data: []byte(document), label: c.b}).Decode(&value); err != nil || value.Name != name {
				t.Fatalf("decoded %+v: %v", value, err)
			}
			c.expectString("value", value.Name, c.trusted(len(name), "."))
		})
	})
}
