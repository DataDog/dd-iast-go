// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sql

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"

	"github.com/DataDog/dd-iast-go/internal/injection"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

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
	if woven {
		telemetry.InstrumentedSink[constants.VulnerabilityTypeSqlInjection].Add(injection.SQLHooks)
	}
	if !heapranges.Enabled() {
		return
	}
	hooksReady.Store(true)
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
	queries := [injection.SQLHooks]func() error{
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
	names := [injection.SQLHooks]string{"DB.QueryContext", "DB.ExecContext", "DB.PrepareContext", "Tx.QueryContext", "Tx.ExecContext", "Tx.PrepareContext", "Conn.QueryContext", "Conn.ExecContext", "Conn.PrepareContext"}
	for i, call := range queries {
		if !injection.Probe(uint8(i), call) {
			return "sink probe: " + names[i]
		}
	}
	return ""
}
