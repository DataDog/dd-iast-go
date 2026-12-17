// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package strconv

import _ "unsafe"

//go:linkname __dd_iast_strconv_ready runtime.ddiastStrconvIsReady
func __dd_iast_strconv_ready() bool

//go:linkname __dd_iast_strconv_woven github.com/DataDog/dd-iast-go/internal/taint/propagation.strconvWoven
var __dd_iast_strconv_woven bool

func init() { __dd_iast_strconv_woven = true }

//go:linkname __dd_iast_strconv_enter github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterStrconv
func __dd_iast_strconv_enter(uint8) bool

//go:linkname __dd_iast_strconv_quoted github.com/DataDog/dd-iast-go/internal/taint/propagation.StrconvQuoted
//go:noescape
func __dd_iast_strconv_quoted(string, string, byte, bool, bool)

//go:linkname __dd_iast_strconv_unquoted github.com/DataDog/dd-iast-go/internal/taint/propagation.StrconvUnquoted
//go:noescape
func __dd_iast_strconv_unquoted(string, string)

//go:linkname __dd_iast_strconv_appended github.com/DataDog/dd-iast-go/internal/taint/propagation.StrconvAppended
//go:noescape
func __dd_iast_strconv_appended([]byte, []byte, string, bool, bool)
