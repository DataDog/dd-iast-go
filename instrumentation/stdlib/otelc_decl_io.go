// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package io

import _ "unsafe"

//go:linkname __dd_iast_readall_ready runtime.ddiastReadAllIsReady
func __dd_iast_readall_ready() bool

//go:linkname __dd_iast_io_woven github.com/DataDog/dd-iast-go/internal/taint/propagation.ioWoven
var __dd_iast_io_woven bool

func init() { __dd_iast_io_woven = true }

//go:linkname __dd_iast_enter_readall github.com/DataDog/dd-iast-go/internal/taint/propagation.EnterReadAll
func __dd_iast_enter_readall(uint8) bool

//go:linkname __dd_iast_readall github.com/DataDog/dd-iast-go/internal/taint/propagation.ReadAll
func __dd_iast_readall(Reader) ([]byte, error)
