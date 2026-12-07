// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package injection

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"os/exec"
	"sync/atomic"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

var probed atomic.Uint32

func consumeProbe(hook uint8) bool {
	if hook > 9 || !heapranges.TakeGoroutineToken(20+hook) {
		return false
	}
	probed.Or(1 << hook)
	return true
}

type probeDriver struct{}
type probeConnector struct{}
type probeConn struct{}
type probeStmt struct{}
type probeTx struct{}
type probeRows struct{}

func (probeDriver) Open(string) (driver.Conn, error)                { return probeConn{}, nil }
func (probeConnector) Connect(context.Context) (driver.Conn, error) { return probeConn{}, nil }
func (probeConnector) Driver() driver.Driver                        { return probeDriver{} }
func (probeConn) Prepare(string) (driver.Stmt, error)               { return probeStmt{}, nil }
func (probeConn) Close() error                                      { return nil }
func (probeConn) Begin() (driver.Tx, error)                         { return probeTx{}, nil }
func (probeConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return probeRows{}, nil
}
func (probeConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}
func (probeStmt) Close() error                               { return nil }
func (probeStmt) NumInput() int                              { return -1 }
func (probeStmt) Exec([]driver.Value) (driver.Result, error) { return driver.RowsAffected(0), nil }
func (probeStmt) Query([]driver.Value) (driver.Rows, error)  { return probeRows{}, nil }
func (probeTx) Commit() error                                { return nil }
func (probeTx) Rollback() error                              { return nil }
func (probeRows) Columns() []string                          { return nil }
func (probeRows) Close() error                               { return nil }
func (probeRows) Next([]driver.Value) error                  { return io.EOF }

func init() {
	if sqlWoven {
		telemetry.InstrumentedSink[constants.VulnerabilityTypeSqlInjection].Add(9)
	}
	if commandWoven {
		telemetry.InstrumentedSink[constants.VulnerabilityTypeCommandInjection].Add(1)
	}
	hooksReady.Store(true)
	if !heapranges.Enabled() {
		return
	}
	defer heapranges.Recover("sink probe")
	if reason := probeSinks(); reason != "" {
		telemetry.HeapTaintProbeFailures.Add(1)
		heapranges.Trip(reason)
	}
}

func probeSinks() string {
	db := sql.OpenDB(probeConnector{})
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "sink probe: begin"
	}
	defer func() { _ = tx.Rollback() }()
	conn, err := db.Conn(ctx)
	if err != nil {
		return "sink probe: connection"
	}
	defer func() { _ = conn.Close() }()
	queries := []func() error{
		func() error {
			rows, err := db.QueryContext(ctx, "probe")
			if err == nil {
				err = rows.Close()
			}
			return err
		},
		func() error { _, err := db.ExecContext(ctx, "probe"); return err },
		func() error {
			stmt, err := db.PrepareContext(ctx, "probe")
			if err == nil {
				err = stmt.Close()
			}
			return err
		},
		func() error {
			rows, err := tx.QueryContext(ctx, "probe")
			if err == nil {
				err = rows.Close()
			}
			return err
		},
		func() error { _, err := tx.ExecContext(ctx, "probe"); return err },
		func() error {
			stmt, err := tx.PrepareContext(ctx, "probe")
			if err == nil {
				err = stmt.Close()
			}
			return err
		},
		func() error {
			rows, err := conn.QueryContext(ctx, "probe")
			if err == nil {
				err = rows.Close()
			}
			return err
		},
		func() error { _, err := conn.ExecContext(ctx, "probe"); return err },
		func() error {
			stmt, err := conn.PrepareContext(ctx, "probe")
			if err == nil {
				err = stmt.Close()
			}
			return err
		},
	}
	names := [...]string{"DB.QueryContext", "DB.ExecContext", "DB.PrepareContext", "Tx.QueryContext", "Tx.ExecContext", "Tx.PrepareContext", "Conn.QueryContext", "Conn.ExecContext", "Conn.PrepareContext"}
	for i, call := range queries {
		heapranges.SetGoroutineToken(uint8(20 + i))
		err := call()
		heapranges.TakeGoroutineToken(uint8(20 + i))
		if err != nil || probed.Load()&(1<<i) == 0 {
			return "sink probe: " + names[i]
		}
	}
	heapranges.SetGoroutineToken(29)
	_ = (&exec.Cmd{}).Start()
	heapranges.TakeGoroutineToken(29)
	if probed.Load()&(1<<9) == 0 {
		return "sink probe: Cmd.Start"
	}
	return ""
}
