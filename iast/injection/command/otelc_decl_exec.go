// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package exec

import (
	"context"
	"sync/atomic"
	_ "unsafe"
)

//go:linkname __dd__iast_ReportCommand__ github.com/DataDog/dd-iast-go/iast/injection/command.ReportCommand
func __dd__iast_ReportCommand__(context.Context, string, []string)

//go:linkname __dd__iast_hooksReady__ github.com/DataDog/dd-iast-go/iast/injection/command.hooksReady
var __dd__iast_hooksReady__ atomic.Bool

//go:linkname __dd__iast_commandWoven__ github.com/DataDog/dd-iast-go/iast/injection/command.woven
var __dd__iast_commandWoven__ bool

func init() { __dd__iast_commandWoven__ = true }
