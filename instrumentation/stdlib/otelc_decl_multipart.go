// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package multipart

import (
	"sync/atomic"
	_ "unsafe"
)

//go:linkname __dd_iast_multipart_ready github.com/DataDog/dd-iast-go/internal/taint/sources.multipartReady
var __dd_iast_multipart_ready atomic.Bool

//go:linkname __dd_iast_multipart_woven github.com/DataDog/dd-iast-go/internal/taint/sources.multipartWoven
var __dd_iast_multipart_woven bool

func init() { __dd_iast_multipart_woven = true }

//go:linkname __dd_iast_multipart_enter github.com/DataDog/dd-iast-go/internal/taint/sources.EnterMultipartForm
func __dd_iast_multipart_enter(uint8) bool

//go:linkname __dd_iast_multipart_form github.com/DataDog/dd-iast-go/internal/taint/sources.MultipartForm
func __dd_iast_multipart_form(*Form)

//go:noinline
func __dd_iast_multipart_read_form(r *Reader, maxMemory int64) (*Form, error) {
	form, err := r.readForm(maxMemory)
	__dd_iast_multipart_form(form)
	return form, err
}
