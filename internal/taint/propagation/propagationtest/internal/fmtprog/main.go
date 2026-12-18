// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Command fmtprog calls fmt, strings, bytes and encoding/json, the readers of bufio, bytes and strings, and the
// request sources, with values that the compiler can keep on the stack. The escape check compares the decisions
// of the compiler for this program and for these packages, with and without instrumentation.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
)

type point struct{ x, y int }

func (p *point) Format(state fmt.State, _ rune) {
	var digits [8]byte
	digits[0] = byte('0' + p.x%10)
	digits[1] = byte('0' + p.y%10)
	_, _ = state.Write(digits[:2])
}

type name struct{ first, last string }

func (n *name) String() string { return n.first + " " + n.last }

//go:noinline
func formats(text string, raw []byte, number int) int {
	var local [16]byte
	copy(local[:], text)
	p := point{x: number, y: number + 1}
	n := name{first: text, last: text}
	total := len(fmt.Sprintf("%s|%10s|%-10.3s", text, text, text))
	total += len(fmt.Sprintf("%q|%+q|%#q", text, text, text))
	total += len(fmt.Sprintf("%x|% X|%#x", text, raw, local[:]))
	total += len(fmt.Sprintf("%s|%v|%d", raw, local[:4], number))
	total += len(fmt.Sprintf("%v|%s", &p, &n))
	total += len(fmt.Sprint(text, number, &p))
	total += len(fmt.Sprintln(text, number))
	total += len(fmt.Errorf("%s: %w", text, io.EOF).Error())
	written, _ := fmt.Fprintf(io.Discard, "%s|%q|%x", text, text, local[:])
	return total + written
}

//go:noinline
func reads(text string, raw []byte) int {
	var local [32]byte
	fromString := strings.NewReader(text)
	total, _ := fromString.Read(local[:])
	n, _ := fromString.ReadAt(local[:4], 1)
	total += n
	fromBytes := bytes.NewReader(raw)
	n, _ = fromBytes.Read(local[:])
	total += n
	n, _ = fromBytes.ReadAt(local[:2], 0)
	total += n
	buffered := bufio.NewReaderSize(strings.NewReader(text), 16)
	n, _ = buffered.Read(local[:2])
	total += n
	peeked, _ := buffered.Peek(1)
	line, _ := buffered.ReadBytes('\n')
	n, _ = buffered.Read(local[:])
	return total + n + len(peeked) + len(line)
}

func main() {
	if formats("text", []byte("bytes"), len(os.Args))+texts("text", []byte("bytes"), len(os.Args))+transforms(`"te xt\n"`, len(os.Args))+reads("text\nmore text", []byte("bytes"))+
		decodes([]byte(`{"name":"te\txt","count":"7","Tags":["a","b"]}`))+requests("text", []byte("bytes")) == 0 {
		os.Exit(1)
	}
}
