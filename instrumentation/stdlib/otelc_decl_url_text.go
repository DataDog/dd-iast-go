// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package url

import _ "unsafe"

//go:linkname __dd_iast_url_ready runtime.ddiastURLIsReady
func __dd_iast_url_ready() bool

//go:linkname __dd_iast_url_text_woven github.com/DataDog/dd-iast-go/internal/taint/propagation.urlWoven
var __dd_iast_url_text_woven bool

func init() { __dd_iast_url_text_woven = true }

//go:linkname __dd_iast_url_enter github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterURL
func __dd_iast_url_enter(uint8) bool

//go:linkname __dd_iast_url_unescaped github.com/DataDog/dd-iast-go/internal/taint/propagation.URLUnescaped
//go:noescape
func __dd_iast_url_unescaped(string, string)

//go:linkname __dd_iast_url_escaped github.com/DataDog/dd-iast-go/internal/taint/propagation.URLEscaped
//go:noescape
func __dd_iast_url_escaped(string, string)
