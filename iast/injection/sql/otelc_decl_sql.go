// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build ignore

package sql

import (
	"context"
	"sync/atomic"
	_ "unsafe"
)

//go:linkname __dd__iast_ReportSQL__ github.com/DataDog/dd-iast-go/iast/injection/sql.ReportSQL
func __dd__iast_ReportSQL__(context.Context, string, uint8)

//go:linkname __dd__iast_hooksReady__ github.com/DataDog/dd-iast-go/iast/injection/sql.hooksReady
var __dd__iast_hooksReady__ atomic.Bool

//go:linkname __dd__iast_sqlWoven__ github.com/DataDog/dd-iast-go/iast/injection/sql.woven
var __dd__iast_sqlWoven__ bool

func init() { __dd__iast_sqlWoven__ = true }
