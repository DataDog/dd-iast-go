// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/_integration/otelc/internal/testdata/initsinks"
	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/spans"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/taint"
	httptrace "github.com/DataDog/dd-trace-go/contrib/net/http/v2"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
)

type sinkDriver struct{}
type sinkConn struct{}
type sinkStmt struct{}
type sinkTx struct{}
type sinkRows struct{}

func (sinkDriver) Open(string) (driver.Conn, error)  { return sinkConn{}, nil }
func (sinkConn) Prepare(string) (driver.Stmt, error) { return sinkStmt{}, nil }
func (sinkConn) Close() error                        { return nil }
func (sinkConn) Begin() (driver.Tx, error)           { return sinkTx{}, nil }
func (sinkConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return sinkRows{}, nil
}
func (sinkConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}
func (sinkStmt) Close() error                               { return nil }
func (sinkStmt) NumInput() int                              { return -1 }
func (sinkStmt) Exec([]driver.Value) (driver.Result, error) { return driver.RowsAffected(0), nil }
func (sinkStmt) Query([]driver.Value) (driver.Rows, error)  { return sinkRows{}, nil }
func (sinkTx) Commit() error                                { return nil }
func (sinkTx) Rollback() error                              { return nil }
func (sinkRows) Columns() []string                          { return nil }
func (sinkRows) Close() error                               { return nil }
func (sinkRows) Next([]driver.Value) error                  { return io.EOF }

func sinkChild(t *testing.T) bool {
	t.Helper()
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	if os.Getenv("IAST_INJECTION_CHILD") == "1" {
		// The sink tests send a burst of requests at process start. The taint memory worker maps more than its
		// first slab at its first tick: without it, the burst can run out of taint memory.
		for deadline := time.Now().Add(5 * time.Second); heapranges.Enabled() && heapranges.ReadMemoryStats().MappedBytes < 2<<20 && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$") //nolint:gosec // The test runs its own binary.
	cmd.Env = append(os.Environ(), "IAST_INJECTION_CHILD=1", "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED=true", "DD_IAST_REQUEST_SAMPLING=100")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v: %s", err, output)
	}
	return false
}

func sinkRequest(t *testing.T, call func(context.Context, string)) []model.Vulnerability {
	t.Helper()
	config.RequestSamplingPct = 100
	config.DeduplicationEnabled = false
	mock := mocktracer.Start()
	defer mock.Stop()
	var findings []model.Vulnerability
	wrapped := httptrace.WrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		value := strings.Clone("untrusted-input")
		if !taint.TaintString(r.Context(), value, taint.OriginHTTPRequestParameter, "input") {
			t.Error("could not label input")
			return
		}
		call(r.Context(), value)
		span, ok := tracer.SpanFromContext(r.Context())
		if !ok {
			t.Error("missing server span")
			return
		}
		ann := spans.AnnotationFor(span)
		ann.RLock()
		findings = append(findings, ann.Vulnerabilities...)
		ann.RUnlock()
	}), "test", "test")
	wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://example.test/", nil))
	return findings
}

func TestSQLSinks(t *testing.T) {
	if !sinkChild(t) {
		return
	}
	sql.Register("iast-test-sinks", sinkDriver{})
	db, err := sql.Open("iast-test-sinks", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	calls := []struct {
		name string
		run  func(context.Context, string)
	}{
		{"db query", func(ctx context.Context, q string) {
			rows, _ := db.QueryContext(ctx, q)
			if rows != nil {
				_ = rows.Close()
			}
		}},
		{"db query no context", func(_ context.Context, q string) {
			rows, _ := db.Query(q)
			if rows != nil {
				_ = rows.Close()
			}
		}},
		{"db row", func(ctx context.Context, q string) { _ = db.QueryRowContext(ctx, q).Scan() }},
		{"db row no context", func(_ context.Context, q string) { _ = db.QueryRow(q).Scan() }},
		{"db exec", func(ctx context.Context, q string) { _, _ = db.ExecContext(ctx, q) }},
		{"db exec no context", func(_ context.Context, q string) { _, _ = db.Exec(q) }},
		{"db prepare", func(ctx context.Context, q string) {
			stmt, _ := db.PrepareContext(ctx, q)
			if stmt != nil {
				_ = stmt.Close()
			}
		}},
		{"db prepare no context", func(_ context.Context, q string) {
			stmt, _ := db.Prepare(q)
			if stmt != nil {
				_ = stmt.Close()
			}
		}},
		{"tx query", func(ctx context.Context, q string) {
			rows, _ := tx.QueryContext(ctx, q)
			if rows != nil {
				_ = rows.Close()
			}
		}},
		{"tx query no context", func(_ context.Context, q string) {
			rows, _ := tx.Query(q)
			if rows != nil {
				_ = rows.Close()
			}
		}},
		{"tx row", func(ctx context.Context, q string) { _ = tx.QueryRowContext(ctx, q).Scan() }},
		{"tx row no context", func(_ context.Context, q string) { _ = tx.QueryRow(q).Scan() }},
		{"tx exec", func(ctx context.Context, q string) { _, _ = tx.ExecContext(ctx, q) }},
		{"tx exec no context", func(_ context.Context, q string) { _, _ = tx.Exec(q) }},
		{"tx prepare", func(ctx context.Context, q string) {
			stmt, _ := tx.PrepareContext(ctx, q)
			if stmt != nil {
				_ = stmt.Close()
			}
		}},
		{"tx prepare no context", func(_ context.Context, q string) {
			stmt, _ := tx.Prepare(q)
			if stmt != nil {
				_ = stmt.Close()
			}
		}},
		{"conn query", func(ctx context.Context, q string) {
			rows, _ := conn.QueryContext(ctx, q)
			if rows != nil {
				_ = rows.Close()
			}
		}},
		{"conn row", func(ctx context.Context, q string) { _ = conn.QueryRowContext(ctx, q).Scan() }},
		{"conn exec", func(ctx context.Context, q string) { _, _ = conn.ExecContext(ctx, q) }},
		{"conn prepare", func(ctx context.Context, q string) {
			stmt, _ := conn.PrepareContext(ctx, q)
			if stmt != nil {
				_ = stmt.Close()
			}
		}},
	}
	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			for _, stack := range []bool{true, false} {
				config.StackTraceEnabled = stack
				findings := sinkRequest(t, tc.run)
				if len(findings) != 1 || findings[0].Type != constants.VulnerabilityTypeSqlInjection {
					t.Fatalf("stack=%v findings: %+v", stack, findings)
				}
				if findings[0].Location == nil || !strings.Contains(findings[0].Location.Method, "TestSQLSinks") || !strings.HasSuffix(findings[0].Location.Path, "injection_test.go") {
					t.Fatalf("stack=%v incorrect location: %+v", stack, findings[0].Location)
				}
			}
		})
	}
	for _, query := range []string{"select ?", "select $1"} {
		findings := sinkRequest(t, func(ctx context.Context, value string) { _, _ = db.ExecContext(ctx, query, value) })
		if len(findings) != 0 {
			t.Fatalf("bound argument for %q reported: %+v", query, findings)
		}
	}
}

func TestCommandSinks(t *testing.T) {
	if !sinkChild(t) {
		return
	}
	calls := []struct {
		name string
		run  func(context.Context, string)
	}{
		{"start", func(_ context.Context, value string) {
			cmd := exec.Command("/bin/echo", value) //nolint:gosec // The test checks untrusted command arguments.
			if cmd.Start() == nil {
				_ = cmd.Wait()
			}
		}},
		{"run", func(_ context.Context, value string) { _ = exec.Command("/bin/echo", value).Run() }},                           //nolint:gosec // The test checks untrusted command arguments.
		{"output", func(_ context.Context, value string) { _, _ = exec.Command("/bin/echo", value).Output() }},                  //nolint:gosec // The test checks untrusted command arguments.
		{"combined output", func(_ context.Context, value string) { _, _ = exec.Command("/bin/echo", value).CombinedOutput() }}, //nolint:gosec // The test checks untrusted command arguments.
		{"context", func(ctx context.Context, value string) { _ = exec.CommandContext(ctx, "/bin/echo", value).Run() }},         //nolint:gosec // The test checks untrusted command arguments.
		{"context start", func(ctx context.Context, value string) {
			cmd := exec.CommandContext(ctx, "/bin/echo", value) //nolint:gosec // The test checks untrusted command arguments.
			if cmd.Start() == nil {
				_ = cmd.Wait()
			}
		}},
		{"context output", func(ctx context.Context, value string) { _, _ = exec.CommandContext(ctx, "/bin/echo", value).Output() }}, //nolint:gosec // The test checks untrusted command arguments.
		{"context combined output", func(ctx context.Context, value string) {
			_, _ = exec.CommandContext(ctx, "/bin/echo", value).CombinedOutput() //nolint:gosec // The test checks untrusted command arguments.
		}},
		{"tainted name", func(_ context.Context, value string) { _ = exec.Command(value).Run() }},
		{"tainted context name", func(ctx context.Context, value string) { _ = exec.CommandContext(ctx, value).Run() }}, //nolint:gosec // The test checks an untrusted command name.
	}
	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			for _, stack := range []bool{true, false} {
				config.StackTraceEnabled = stack
				findings := sinkRequest(t, tc.run)
				if len(findings) != 1 || findings[0].Type != constants.VulnerabilityTypeCommandInjection {
					t.Fatalf("stack=%v findings: %+v", stack, findings)
				}
				if findings[0].Location == nil || !strings.Contains(findings[0].Location.Method, "TestCommandSinks") || !strings.HasSuffix(findings[0].Location.Path, "injection_test.go") {
					t.Fatalf("stack=%v incorrect location: %+v", stack, findings[0].Location)
				}
			}
		})
	}
	findings := sinkRequest(t, func(_ context.Context, _ string) { _ = exec.Command("/bin/echo", "clean").Run() })
	if len(findings) != 0 {
		t.Fatalf("clean command reported: %+v", findings)
	}
}

func TestHooksDoNotPanicDuringInit(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("instrumentation required")
	}
	mode := os.Getenv("IAST_INIT_SINK_CHILD")
	if mode == "" {
		for _, mode := range []string{"true", "false"} {
			t.Run(mode, func(t *testing.T) {
				cmd := exec.Command(os.Args[0], "-test.run=^TestHooksDoNotPanicDuringInit$") //nolint:gosec // The test runs its own binary.
				cmd.Env = append(os.Environ(), "IAST_INIT_SINK_CHILD="+mode, "DD_IAST_ENABLED=true", "DD_IAST_TAINT_TRACKING_ENABLED="+mode, "DD_IAST_REQUEST_SAMPLING=100", "IAST_INIT_VALUE=init", "IAST_INIT_SUFFIX=-sink")
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("child: %v: %s", err, output)
				}
			})
		}
		return
	}
	if initsinks.Initial != "init-sink" || initsinks.InitResult != "init-sink" {
		t.Fatalf("initializer = %q, init = %q", initsinks.Initial, initsinks.InitResult)
	}
	if mode == "false" {
		return
	}
	db, err := sql.Open("iast-init-test", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	findings := sinkRequest(t, func(ctx context.Context, value string) { _, _ = db.ExecContext(ctx, value) })
	if len(findings) != 1 || findings[0].Type != constants.VulnerabilityTypeSqlInjection {
		t.Fatalf("findings: %+v", findings)
	}
}

func TestCommandWrapperRedactionWithDifferentArgv0(t *testing.T) {
	if !sinkChild(t) {
		return
	}
	redaction := config.RedactionEnabled
	config.RedactionEnabled = true
	defer func() { config.RedactionEnabled = redaction }()
	for _, wrapper := range []string{"sudo", "doas"} {
		t.Run(wrapper, func(t *testing.T) {
			findings := sinkRequest(t, func(_ context.Context, value string) {
				cmd := exec.Command("/does-not-exist/" + wrapper) //nolint:gosec // The test checks command evidence without starting a program.
				cmd.Args = []string{value, "safe-command", "secret-argument"}
				_ = cmd.Start()
			})
			if len(findings) != 1 || findings[0].Evidence == nil {
				t.Fatalf("findings: %+v", findings)
			}
			var raw strings.Builder
			for _, part := range findings[0].Evidence.ValueParts {
				raw.WriteString(part.Value)
			}
			if !strings.Contains(raw.String(), "safe-command") || strings.Contains(raw.String(), "secret-argument") || strings.Contains(raw.String(), "untrusted-input") {
				t.Fatalf("unexpected command evidence: %+v", findings[0].Evidence)
			}
		})
	}
}

func TestCommandPathDifferentFromFirstArgument(t *testing.T) {
	if !sinkChild(t) {
		return
	}
	findings := sinkRequest(t, func(_ context.Context, value string) {
		cmd := exec.Command("/bin/echo")
		cmd.Path = value
		cmd.Args = []string{"different"}
		_ = cmd.Start()
	})
	if len(findings) != 1 || findings[0].Type != constants.VulnerabilityTypeCommandInjection {
		t.Fatalf("findings: %+v", findings)
	}
}
