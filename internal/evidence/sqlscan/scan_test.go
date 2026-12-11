// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sqlscan

import (
	"strings"
	"testing"

	"github.com/DataDog/go-sqllexer"
	"github.com/stretchr/testify/require"
)

func TestScanIntervalsPerDialect(t *testing.T) {
	for _, dialect := range dialects {
		t.Run(string(dialect), func(t *testing.T) {
			query := "SELECT a/123456789012, 'secret' /* hidden */"
			scan, ok := ScanDialect(query, dialect)
			require.True(t, ok)
			for _, value := range []string{"123456789012", "secret", " hidden "} {
				start := strings.Index(query, value)
				found := false
				for _, interval := range scan.Sensitive {
					if interval.Start <= start && interval.End >= start+len(value) {
						found = true
					}
				}
				require.Truef(t, found, "%q was not sensitive", value)
			}
		})
	}
	for _, dialect := range dialects {
		for _, query := range []string{"SELECT +0xab1234567890", "SELECT -0xab1234567890"} {
			scan, ok := ScanDialect(query, dialect)
			require.True(t, ok)
			start := strings.Index(query, "0x")
			found := false
			for _, interval := range scan.Sensitive {
				found = found || interval.Start <= start && interval.End == len(query)
			}
			require.True(t, found, query)
		}
	}
	oracle, ok := ScanDialect("SELECT Q'[secret]'", sqllexer.DBMSOracle)
	require.True(t, ok)
	require.Contains(t, oracle.Sensitive, Interval{10, 16})
	postgres, ok := ScanDialect("SELECT $func$secret$func$", sqllexer.DBMSPostgres)
	require.True(t, ok)
	require.Contains(t, postgres.Sensitive, Interval{13, 19})
}

func TestScansAreIndependent(t *testing.T) {
	for _, query := range []string{"SELECT q'[a'b]' --x", "SELECT $func$body$func$ /*x*/", "SELECT col#hidden\n FROM users"} {
		union, ok := SensitiveIntervals(query, nil)
		require.True(t, ok, query)
		for _, dialect := range dialects {
			scan, ok := ScanDialect(query, dialect)
			require.True(t, ok, "%s: %s", dialect, query)
			for _, interval := range scan.Sensitive {
				require.Contains(t, union, interval, "%s: %s", dialect, query)
			}
		}
	}
}

func TestScanFailsClosed(t *testing.T) {
	for _, query := range []string{"SELECT \x00 'secret'", "SELECT /* secret", "SELECT col$x", "SELECT V$SESSION FROM dual", "SELECT q'[secret"} {
		t.Run(query, func(t *testing.T) {
			_, ok := SensitiveIntervals(query, nil)
			require.False(t, ok)
		})
	}
	query := "SELECT col/*hidden*/FROM t"
	intervals, ok := SensitiveIntervals(query, nil)
	require.True(t, ok)
	require.Contains(t, intervals, Interval{12, 18})
	query = "SELECT col, q'[x'hiddenmarker'X]'"
	start := strings.Index(query, "hiddenmarker")
	_, ok = SensitiveIntervals(query, []Interval{{start, start + len("hiddenmarker")}})
	require.False(t, ok)
	_, ok = SensitiveIntervals(query, []Interval{{7, 10}})
	require.True(t, ok)
}
