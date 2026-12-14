// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"unicode"
)

var (
	allocationMixed    = "A Mixed Case Value, With Some Words"
	allocationRunes    = "des données en français"
	allocationReplacer = strings.NewReplacer("a", "<a>", "e", "<e>")
	allocationParts    = []string{allocationText, allocationMixed, allocationRunes}
	allocationSlices   = [][]byte{allocationBytes, []byte(allocationMixed)}
)

// textAllocations returns 1 line for each call shape of strings and bytes, with the number of heap allocations
// of 1 call.
func textAllocations() string {
	shapes := []struct {
		name string
		call func() int
	}{
		{"Builder", func() int {
			var b strings.Builder
			b.WriteString(allocationText)
			b.Write(allocationBytes)
			b.WriteByte('|')
			return b.Len()
		}},
		{"Builder with Grow", func() int {
			var b strings.Builder
			b.Grow(128)
			b.WriteString(allocationText)
			b.WriteString(allocationMixed)
			return len(b.String())
		}},
		{"strings.Join", func() int { return len(strings.Join(allocationParts, ", ")) }},
		{"strings.Repeat", func() int { return len(strings.Repeat(allocationMixed, 3)) }},
		{"strings.Replace", func() int { return len(strings.Replace(allocationText, "value", "v", 2)) }},
		{"strings.ReplaceAll", func() int { return len(strings.ReplaceAll(allocationText, " ", "_")) }},
		{"strings.ToUpper", func() int { return len(strings.ToUpper(allocationMixed)) }},
		{"strings.ToLower", func() int { return len(strings.ToLower(allocationMixed)) }},
		{"strings.ToUpper of runes", func() int { return len(strings.ToUpper(allocationRunes)) }},
		{"strings.ToLower with no change", func() int { return len(strings.ToLower(allocationText)) }},
		{"strings.Map", func() int { return len(strings.Map(unicode.ToTitle, allocationRunes)) }},
		{"strings.Map with no change", func() int { return len(strings.Map(unicode.ToLower, allocationText)) }},
		{"Replacer.Replace", func() int { return len(allocationReplacer.Replace(allocationText)) }},
		{"Replacer.WriteString", func() int {
			var b strings.Builder
			n, _ := allocationReplacer.WriteString(&b, allocationText)
			return n
		}},
		{"Buffer", func() int {
			var b bytes.Buffer
			b.Write(allocationBytes)
			b.WriteString(allocationText)
			b.WriteByte('|')
			return b.Len()
		}},
		{"Buffer on the stack", func() int {
			var b bytes.Buffer
			b.WriteString("id=")
			b.WriteByte('7')
			return b.Len()
		}},
		{"Buffer with Reset and Truncate", func() int {
			var b bytes.Buffer
			b.Write(allocationBytes)
			b.Truncate(10)
			b.WriteString(allocationText)
			b.Reset()
			b.WriteString(allocationMixed)
			return b.Len()
		}},
		{"Buffer.ReadFrom", func() int {
			var b bytes.Buffer
			n, _ := b.ReadFrom(strings.NewReader(allocationText))
			return int(n)
		}},
		{"Fprintf to a Buffer", func() int {
			var b bytes.Buffer
			n, _ := fmt.Fprintf(&b, "%s|%d", allocationText, 7)
			return n
		}},
		{"bytes.Join", func() int { return len(bytes.Join(allocationSlices, []byte(", "))) }},
		{"bytes.Repeat", func() int { return len(bytes.Repeat(allocationBytes, 3)) }},
		{"bytes.Replace", func() int { return len(bytes.Replace(allocationBytes, []byte("value"), []byte("v"), 2)) }},
		{"bytes.ReplaceAll", func() int { return len(bytes.ReplaceAll(allocationBytes, []byte(" "), []byte("_"))) }},
		{"bytes.ToUpper", func() int { return len(bytes.ToUpper(allocationBytes)) }},
		{"bytes.ToLower of runes", func() int { return len(bytes.ToLower([]byte(allocationRunes))) }},
		{"bytes.Map", func() int { return len(bytes.Map(unicode.ToUpper, allocationBytes)) }},
	}
	var lines strings.Builder
	for _, shape := range shapes {
		allocations := testing.AllocsPerRun(200, func() { allocationSink += shape.call() })
		fmt.Fprintf(&lines, "%s\t%v\n", shape.name, allocations)
	}
	return lines.String()
}
