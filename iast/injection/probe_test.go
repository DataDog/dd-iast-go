// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package injection

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"testing"
)

func TestProbeDriverFallbacks(t *testing.T) {
	stmt := probeStmt{}
	if got := stmt.NumInput(); got != -1 {
		t.Fatalf("NumInput = %d, want -1", got)
	}
	result, err := stmt.Exec(nil)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := result.RowsAffected(); err != nil || count != 0 {
		t.Fatalf("RowsAffected = %d, %v", count, err)
	}
	rows, err := stmt.Query(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows.Columns()) != 0 {
		t.Fatalf("Columns = %v, want none", rows.Columns())
	}
	if err := rows.Next(make([]driver.Value, 0)); !errors.Is(err, io.EOF) {
		t.Fatalf("Next = %v, want EOF", err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stmt.Close(); err != nil {
		t.Fatal(err)
	}
	tx := probeTx{}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
}

func TestProbeMissingHooks(t *testing.T) {
	mode := os.Getenv("IAST_MISSING_PROBE_CHILD")
	if mode == "" {
		for _, mode := range []string{"sql", "command"} {
			t.Run(mode, func(t *testing.T) {
				cmd := exec.Command(os.Args[0], "-test.run=^TestProbeMissingHooks$") //nolint:gosec // The test runs its own binary.
				cmd.Env = append(os.Environ(), "IAST_MISSING_PROBE_CHILD="+mode, "DD_IAST_ENABLED=false", "DD_IAST_TAINT_TRACKING_ENABLED=false")
				if dir := os.Getenv("DD_IAST_TEST_GOCOVERDIR"); dir != "" {
					cmd.Args = append(cmd.Args, "-test.gocoverdir="+dir)
				}
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("child: %v: %s", err, output)
				}
			})
		}
		return
	}
	hooksReady.Store(false)
	probed.Store(0)
	want := "sink probe: DB.QueryContext"
	if mode == "command" {
		probed.Store((1 << 9) - 1)
		want = "sink probe: Cmd.Start"
	}
	sql.Register("datadog-iast-probe", probeDriver{})
	before := sql.Drivers()
	if got := probeSinks(); got != want {
		t.Fatalf("probeSinks = %q, want %q", got, want)
	}
	if after := sql.Drivers(); !slices.Equal(before, after) {
		t.Fatalf("drivers changed: before %v, after %v", before, after)
	}
}
