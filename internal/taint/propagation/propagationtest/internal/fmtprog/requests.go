// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"bufio"
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
)

// requests calls the hooked functions of io, mime/multipart, net/http and net/url.
//
//go:noinline
func requests(text string, raw []byte) int {
	var local [32]byte
	data, _ := io.ReadAll(bytes.NewReader(raw))
	total := len(data)
	if form, err := multipart.NewReader(bytes.NewReader(raw), "boundary").ReadForm(1 << 10); err == nil {
		total += len(form.Value)
	}
	request := http.Request{URL: &url.URL{RawQuery: text}, Header: http.Header{}}
	total += len(request.FormValue(text)) + len(request.PostFormValue(text)) + len(request.PathValue(text))
	total += len(request.Cookies()) + len(request.CookiesNamed(text))
	if cookie, err := request.Cookie(text); err == nil {
		total += len(cookie.Value)
	}
	if parsed, err := http.ReadRequest(bufio.NewReader(strings.NewReader(text))); err == nil {
		n, _ := parsed.Body.Read(local[:])
		total += n
	}
	values := url.Values{text: {text}}
	return total + len(values.Get(text))
}
