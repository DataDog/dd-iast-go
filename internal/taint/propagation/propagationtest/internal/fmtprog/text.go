// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"bytes"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// counter is a reader and a mapping function with a state that the compiler can keep on the stack.
type counter struct{ calls int }

// ended is the error of a counter, which has no byte to give: a read loop on a counter ends.
type ended struct{}

func (ended) Error() string { return "no more bytes" }

func (c *counter) Read(p []byte) (int, error) {
	c.calls++
	return 0, ended{}
}

func (c *counter) upper(r rune) rune {
	c.calls++
	return unicode.ToUpper(r)
}

//go:noinline
func texts(text string, raw []byte, number int) int {
	var local [16]byte
	copy(local[:], text)
	var c counter
	shift := rune(1)
	if number > 1 {
		shift = 2
	}
	replacer := strings.NewReplacer("t", "T")

	var builder strings.Builder
	builder.Grow(64)
	builder.WriteString(text)
	builder.Write(local[:4])
	builder.WriteByte(byte('0' + number%10))
	total := len(builder.String())
	written, _ := replacer.WriteString(&builder, text)
	total += written + len(replacer.Replace(text))
	total += len(strings.Join([]string{text, text}, ", ")) + len(strings.Repeat(text, 3))
	total += len(strings.Replace(text, "t", "T", 1)) + len(strings.ReplaceAll(text, "t", "T"))
	total += len(strings.ToUpper(text)) + len(strings.ToLower(text))
	total += len(strings.Map(c.upper, text)) + len(strings.Map(func(r rune) rune { return r + shift }, text))

	var buffer bytes.Buffer
	buffer.Write(local[:])
	buffer.WriteString(text)
	buffer.WriteByte('|')
	buffer.Truncate(8)
	read, _ := buffer.ReadFrom(&c)
	total += buffer.Len() + int(read) + len(buffer.String())
	buffer.Reset()
	over := bytes.NewBuffer(local[:0])
	over.Write(raw[:1])
	total += over.Len()
	total += len(bytes.Join([][]byte{raw, local[:]}, local[:1])) + len(bytes.Repeat(local[:2], 3))
	total += len(bytes.Replace(local[:], raw[:1], local[:2], 1)) + len(bytes.ReplaceAll(raw, local[:1], raw))
	total += len(bytes.ToUpper(local[:])) + len(bytes.ToLower(raw))
	total += len(bytes.Map(c.upper, local[:])) + len(bytes.Map(func(r rune) rune { return r + shift }, raw))
	return total + c.calls
}

//go:noinline
func transforms(text string, number int) int {
	var local [64]byte
	copy(local[:], text)
	total := len(strconv.Quote(text)) + len(strconv.QuoteToASCII(text)) + len(strconv.QuoteToGraphic(text))
	total += len(strconv.AppendQuote(local[:0], text))
	total += len(strconv.AppendQuoteToASCII(local[:8], text))
	total += len(strconv.AppendQuoteToGraphic(local[:number], text))
	unquoted, _ := strconv.Unquote(text)
	prefix, _ := strconv.QuotedPrefix(text)
	query, _ := url.QueryUnescape(text)
	path, _ := url.PathUnescape(text)
	total += len(unquoted) + len(prefix) + len(query) + len(path)
	total += len(url.QueryEscape(text)) + len(url.PathEscape(text))
	location := url.URL{Path: text, RawQuery: text}
	return total + len(location.EscapedPath()) + len(location.Query())
}
