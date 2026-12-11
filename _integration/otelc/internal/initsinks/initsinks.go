// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package initsinks

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"os"
	"os/exec"
)

type drv struct{}
type conn struct{}
type stmt struct{}
type tx struct{}

func (drv) Open(string) (driver.Conn, error)            { return conn{}, nil }
func (conn) Prepare(string) (driver.Stmt, error)        { return stmt{}, nil }
func (conn) Close() error                               { return nil }
func (conn) Begin() (driver.Tx, error)                  { return tx{}, nil }
func (stmt) Close() error                               { return nil }
func (stmt) NumInput() int                              { return -1 }
func (stmt) Exec([]driver.Value) (driver.Result, error) { return driver.RowsAffected(0), nil }
func (stmt) Query([]driver.Value) (driver.Rows, error)  { return nil, driver.ErrSkip }
func (tx) Commit() error                                { return nil }
func (tx) Rollback() error                              { return nil }

var initialBytes = []byte(os.Getenv("IAST_INIT_VALUE"))
var Initial = call()
var InitBytes []byte
var InitResult string

func call() string {
	sql.Register("iast-init-test", drv{})
	db, err := sql.Open("iast-init-test", "")
	if err == nil {
		rows, _ := db.QueryContext(context.Background(), "init")
		if rows != nil {
			_ = rows.Close()
		}
		_ = db.Close()
	}
	_ = (&exec.Cmd{}).Start()
	return string(initialBytes) + os.Getenv("IAST_INIT_SUFFIX")
}

func init() {
	InitBytes = []byte(os.Getenv("IAST_INIT_VALUE"))
	InitResult = string(InitBytes) + os.Getenv("IAST_INIT_SUFFIX")
	db, err := sql.Open("iast-init-test", "")
	if err == nil {
		rows, _ := db.QueryContext(context.Background(), InitResult)
		if rows != nil {
			_ = rows.Close()
		}
		_ = db.Close()
	}
	_ = (&exec.Cmd{}).Start()
}
