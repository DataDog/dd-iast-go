// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package exec

import (
	"context"
	_ "unsafe"
)

//go:linkname __dd__iast_ReportCommand__ github.com/DataDog/dd-iast-go/iast/injection.ReportCommand
func __dd__iast_ReportCommand__(context.Context, string, []string)

//go:linkname __dd__iast_RegisterCommandSinks__ github.com/DataDog/dd-iast-go/iast/injection.RegisterCommandSinks
func __dd__iast_RegisterCommandSinks__(uint)

func init() { __dd__iast_RegisterCommandSinks__(1) }
