// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sql

import (
	"flag"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/testutil/sinktest"
)

var updateSinkGolden = flag.Bool("update-sink-golden", false, "update sink drift goldens")

func TestSinkDrift(t *testing.T) {
	var names []string
	for _, receiver := range []string{"*DB", "*Tx"} {
		for _, name := range []string{"Query", "QueryContext", "QueryRow", "QueryRowContext", "Exec", "ExecContext", "Prepare", "PrepareContext"} {
			names = append(names, receiver+"."+name)
		}
	}
	for _, name := range []string{"QueryContext", "QueryRowContext", "ExecContext", "PrepareContext"} {
		names = append(names, "*Conn."+name)
	}
	sinktest.Drift(t, *updateSinkGolden, "database/sql/sql.go", names...)
}
