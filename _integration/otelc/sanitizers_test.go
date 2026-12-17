// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/lib/pq"
)

// The values are longer than 32 bytes: taint is not tracked in a shorter result that stays on the stack.
const (
	sanitizerPlain   = reportQueryValue
	sanitizerSpecial = `o'reilly-"double"-back\slash-0123456789-abcdefghijklmnop`
	sanitizerPrefix  = "SELECT * FROM t WHERE c = "
	sanitizerSuffix  = " ORDER BY c"
)

// sanitizerFixture holds 2 pgx connections with no server: EscapeString reads only the parameters of the
// session. The second connection has a session in which EscapeString returns an error.
type sanitizerFixture struct{ conn, failing *pgconn.PgConn }

func newSanitizerFixture(t *testing.T) *sanitizerFixture {
	t.Helper()
	connect := func(conforming string) *pgconn.PgConn {
		config, err := pgconn.ParseConfig("host=localhost user=test dbname=test sslmode=disable")
		if err != nil {
			t.Fatal(err)
		}
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		conn, err := pgconn.Construct(&pgconn.HijackedConn{
			Conn:              client,
			ParameterStatuses: map[string]string{"standard_conforming_strings": conforming, "client_encoding": "UTF8"},
			Config:            config,
		})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	return &sanitizerFixture{conn: connect("on"), failing: connect("off")}
}

// sqlSanitizer is 1 way to make a value safe for a query.
type sqlSanitizer struct {
	name string
	// safe returns the text that a correct application puts in the query for v.
	safe func(f *sanitizerFixture, v string) (string, error)
	// raw returns the text that the query has when the application does not sanitize v.
	raw func(v string) string
}

func quotedRaw(quote string) func(string) string {
	return func(v string) string { return quote + v + quote }
}

var sqlSanitizers = []sqlSanitizer{
	{"quote-literal", func(_ *sanitizerFixture, v string) (string, error) { return pq.QuoteLiteral(v), nil }, quotedRaw("'")},
	{"quote-identifier", func(_ *sanitizerFixture, v string) (string, error) { return pq.QuoteIdentifier(v), nil }, quotedRaw(`"`)},
	{"buffer-quote-identifier", func(_ *sanitizerFixture, v string) (string, error) {
		var buffer bytes.Buffer
		pq.BufferQuoteIdentifier(v, &buffer)
		return buffer.String(), nil
	}, quotedRaw(`"`)},
	{"identifier-sanitize", func(_ *sanitizerFixture, v string) (string, error) { return pgx.Identifier{v}.Sanitize(), nil }, quotedRaw(`"`)},
	{"identifier-sanitize-two-parts", func(_ *sanitizerFixture, v string) (string, error) {
		return pgx.Identifier{"public", v}.Sanitize(), nil
	}, func(v string) string { return `"public"."` + v + `"` }},
	{"escape-string", func(f *sanitizerFixture, v string) (string, error) {
		escaped, err := f.conn.EscapeString(v)
		return "'" + escaped + "'", err
	}, quotedRaw("'")},
}

var sanitizerCopies = []struct {
	name string
	join func(prefix, text, suffix string) string
}{
	{"concatenation", func(prefix, text, suffix string) string { return prefix + text + suffix }},
	{"sprintf", func(prefix, text, suffix string) string { return fmt.Sprintf("%s%s%s", prefix, text, suffix) }},
	{"builder", func(prefix, text, suffix string) string {
		var builder strings.Builder
		builder.WriteString(prefix)
		builder.WriteString(text)
		builder.WriteString(suffix)
		return builder.String()
	}},
}

type sanitizerCase struct {
	name string
	v, w string
	// query builds the query of the case from the 2 request parameters.
	query func(f *sanitizerFixture, v, w string) (string, error)
	// marked makes the handler require that each tainted range of the query has a known origin and the mark,
	// and that the query has such a range: a query that lost its taint cannot pass.
	marked bool
	check  func(t *testing.T, name string, span sentSpan, query string)
}

func fromParameter(name, value string) taintedPart {
	return taintedPart{value: value, origin: constants.OriginHttpRequestParameter, name: name, source: value}
}

func expectNoFinding(t *testing.T, name string, span sentSpan, _ string) {
	t.Helper()
	checkNoFinding(t, name, span, constants.VulnerabilityTypeSqlInjection)
}

// expectFinding expects 1 finding whose only tainted part is the raw value of a parameter.
func expectFinding(parameter, value string) func(*testing.T, string, sentSpan, string) {
	return func(t *testing.T, name string, span sentSpan, query string) {
		t.Helper()
		checkFinding(t, name, span, constants.VulnerabilityTypeSqlInjection, query, fromParameter(parameter, value))
	}
}

// taintedParts returns the tainted parts of the only SQL injection finding of the span.
func taintedParts(t *testing.T, name string, span sentSpan, query string) []model.ValuePart {
	t.Helper()
	event, _ := span.event(t)
	findings := findingsOf(event, constants.VulnerabilityTypeSqlInjection)
	if len(findings) != 1 || findings[0].Evidence == nil {
		t.Errorf("%s: %d findings, want 1: %+v", name, len(findings), event)
		return nil
	}
	if text, _ := evidenceOf(event, findings[0]); text != query {
		t.Errorf("%s: evidence %q, want %q", name, text, query)
	}
	var parts []model.ValuePart
	for _, part := range findings[0].Evidence.ValueParts {
		if part.SourceIndex != nil {
			parts = append(parts, part)
		}
	}
	return parts
}

func sqlSecure(part model.ValuePart) bool {
	return len(part.SecureMarks) == 1 && part.SecureMarks[0] == constants.VulnerabilityTypeSqlInjection
}

// expectRawAndSanitized expects 1 finding: its first tainted part is the raw value, with no secure mark, and
// each other tainted part has the secure mark of SQL injection.
func expectRawAndSanitized(value string) func(*testing.T, string, sentSpan, string) {
	return func(t *testing.T, name string, span sentSpan, query string) {
		t.Helper()
		parts := taintedParts(t, name, span, query)
		if len(parts) < 2 {
			t.Errorf("%s: %d tainted parts, want the raw part and the sanitized part: %+v", name, len(parts), parts)
			return
		}
		if parts[0].Value != value || len(parts[0].SecureMarks) != 0 {
			t.Errorf("%s: the raw part is %+v", name, parts[0])
		}
		for _, part := range parts[1:] {
			if !sqlSecure(part) {
				t.Errorf("%s: a sanitized part has the secure marks %v: %+v", name, part.SecureMarks, part)
			}
		}
	}
}

// expectUnmarkedFinding expects 1 finding with no secure mark on a part.
func expectUnmarkedFinding(t *testing.T, name string, span sentSpan, query string) {
	t.Helper()
	parts := taintedParts(t, name, span, query)
	if len(parts) == 0 {
		t.Errorf("%s: the finding has no tainted part", name)
	}
	for _, part := range parts {
		if len(part.SecureMarks) != 0 {
			t.Errorf("%s: a part has the secure marks %v: %+v", name, part.SecureMarks, part)
		}
	}
}

// unmarkedRange returns a problem unless each tainted range of the query has a known origin and the mark, and
// the query has such a range.
func unmarkedRange(query string) string {
	ranges := rangesOfString(query)
	if len(ranges) == 0 {
		return "the query has no tainted range"
	}
	for _, r := range ranges {
		if uint64(r.Origin)&heapranges.MaxGeneration == 0 || r.Marks&heapranges.SQLInjectionMark == 0 {
			return fmt.Sprintf("the range %+v has no known origin or no mark", r)
		}
	}
	return ""
}

func runSanitizerQuery(ctx context.Context, db *sql.DB, query string) {
	rows, err := db.QueryContext(ctx, query)
	if err == nil {
		_ = rows.Close()
	}
}

// runSanitizerCases sends 1 request for each case and each transport. The handler builds the query of the case
// from the request parameters "v" and "w", and gives it to database/sql.
func runSanitizerCases(t *testing.T, cases []sanitizerCase) {
	t.Helper()
	fixture := newSanitizerFixture(t)
	db := sourcesDB(t)
	var failed problems
	mux := http.NewServeMux()
	mux.HandleFunc("/case/{index}", func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		index, err := strconv.Atoi(r.PathValue("index"))
		if err != nil || index < 0 || index >= len(cases) {
			failed.add("%s: unknown case", name)
			return
		}
		query, err := cases[index].query(fixture, r.URL.Query().Get("v"), r.URL.Query().Get("w"))
		if err != nil {
			failed.add("%s: %v", name, err)
			return
		}
		if cases[index].marked {
			if problem := unmarkedRange(query); problem != "" {
				failed.add("%s: %s", name, problem)
			}
		}
		runSanitizerQuery(r.Context(), db, query)
	})
	a := startAgent(t, true)
	var names []string
	for _, tr := range transports(t, mux) {
		for i, c := range cases {
			name := tr.name + "/" + c.name
			// The values go in the query as they are. The decoding of an escaped value gives new memory, and
			// this test does not depend on the propagation of taint through that decoding.
			if strings.ContainsAny(c.v+c.w, "%+&#; ") {
				t.Fatalf("%s: a value needs an escape in a URL", name)
			}
			target := fmt.Sprintf("/case/%d?v=%s&w=%s", i, c.v, c.w)
			tr.do(t, request{method: http.MethodGet, target: target, headers: map[string]string{"X-Case": name}})
			names = append(names, name)
		}
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	for i, name := range names {
		c := cases[i%len(cases)]
		query, err := c.query(fixture, c.v, c.w)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		c.check(t, name, spanOf(t, sent, name), query)
	}
}

func sanitizerValues() []struct{ name, value string } {
	return []struct{ name, value string }{{"special-characters", sanitizerSpecial}, {"plain", sanitizerPlain}}
}

func correctUseCases() []sanitizerCase {
	var cases []sanitizerCase
	for _, s := range sqlSanitizers {
		for _, value := range sanitizerValues() {
			for _, copied := range sanitizerCopies {
				cases = append(cases, sanitizerCase{
					name: s.name + "/" + value.name + "/" + copied.name, v: value.value, marked: true, check: expectNoFinding,
					query: func(f *sanitizerFixture, v, _ string) (string, error) {
						text, err := s.safe(f, v)
						return copied.join(sanitizerPrefix, text, sanitizerSuffix), err
					},
				})
			}
		}
	}
	return cases
}

// The mark is on the memory of the output, not on the value: code that calls the sanitizer and then uses the
// raw value must still report.
func ignoredResultCases() []sanitizerCase {
	var cases []sanitizerCase
	for _, value := range sanitizerValues() {
		cases = append(cases, sanitizerCase{
			name: "ignored/" + value.name, v: value.value, check: expectFinding("v", value.value),
			query: func(f *sanitizerFixture, v, _ string) (string, error) {
				_, err := f.conn.EscapeString(v)
				return sanitizerPrefix + "'" + v + "'" + sanitizerSuffix, err
			},
		})
	}
	return append(cases, sanitizerCase{
		name: "error", v: sanitizerSpecial, check: expectFinding("v", sanitizerSpecial),
		query: func(f *sanitizerFixture, v, _ string) (string, error) {
			if escaped, err := f.failing.EscapeString(v); err == nil {
				return "", fmt.Errorf("EscapeString gave %q and no error", escaped)
			}
			return sanitizerPrefix + "'" + v + "'" + sanitizerSuffix, nil
		},
	})
}

// A mark never comes from equal text: a raw parameter that has the text of a sanitized output must report.
func equalTextCases() []sanitizerCase {
	literal := "'" + sanitizerPlain + "'"
	return []sanitizerCase{{
		name: "equal-text", v: sanitizerPlain, w: literal, check: expectFinding("w", literal),
		query: func(_ *sanitizerFixture, v, w string) (string, error) {
			if sanitized := pq.QuoteLiteral(v); sanitized != w {
				return "", fmt.Errorf("the sanitized text is %q, and the raw parameter is %q", sanitized, w)
			}
			return sanitizerPrefix + w + sanitizerSuffix, nil
		},
	}}
}

func rawAndSanitizedCases() []sanitizerCase {
	var cases []sanitizerCase
	for _, s := range sqlSanitizers {
		cases = append(cases, sanitizerCase{
			name: s.name, v: sanitizerPlain, check: expectRawAndSanitized(sanitizerPlain),
			query: func(f *sanitizerFixture, v, _ string) (string, error) {
				text, err := s.safe(f, v)
				return sanitizerPrefix + v + " AND d = " + text + sanitizerSuffix, err
			},
		})
	}
	// The hook of BufferQuoteIdentifier must mark only the bytes that the call appends: a raw value that is
	// already in the buffer keeps its ranges with no mark, and still reports.
	return append(cases, sanitizerCase{
		name: "buffer-quote-identifier-after-raw-value", v: sanitizerPlain, check: expectRawAndSanitized(sanitizerPlain),
		query: func(_ *sanitizerFixture, v, _ string) (string, error) {
			var buffer bytes.Buffer
			buffer.WriteString(sanitizerPrefix)
			buffer.WriteString(v)
			buffer.WriteString(" AND d = ")
			before := buffer.Len()
			pq.BufferQuoteIdentifier(v, &buffer)
			content := buffer.Bytes()
			marked := false
			for _, r := range heapranges.Ranges(unsafe.Pointer(unsafe.SliceData(content)), uintptr(len(content)), nil) { //nolint:gosec // The buffer stays live through the call.
				appended := int(r.Off) >= before
				if !appended && int(r.Off+r.Len) > before {
					return "", fmt.Errorf("the range %+v covers bytes before and after the call", r)
				}
				if appended != (r.Marks&heapranges.SQLInjectionMark != 0) {
					return "", fmt.Errorf("the range %+v (appended: %v) has the marks %d", r, appended, r.Marks)
				}
				marked = marked || appended
			}
			// The test also builds the query from clean constants, for the expected text.
			if len(rangesOfString(v)) != 0 && !marked {
				return "", errors.New("the appended bytes have no marked range")
			}
			buffer.WriteString(sanitizerSuffix)
			return buffer.String(), nil
		},
	})
}

// positiveControlCases are the queries of the correct uses, with no sanitizer.
func positiveControlCases() []sanitizerCase {
	var cases []sanitizerCase
	for _, s := range sqlSanitizers {
		for _, value := range sanitizerValues() {
			cases = append(cases, sanitizerCase{
				name: s.name + "/" + value.name, v: value.value, check: expectFinding("v", value.value),
				query: func(_ *sanitizerFixture, v, _ string) (string, error) {
					return sanitizerPrefix + s.raw(v) + sanitizerSuffix, nil
				},
			})
		}
	}
	return cases
}

// transformedCases change the bytes of a sanitized text: the result is not the output of the sanitizer.
func transformedCases() []sanitizerCase {
	return []sanitizerCase{{
		name: "upper-case", v: sanitizerPlain, check: expectUnmarkedFinding,
		query: func(_ *sanitizerFixture, v, _ string) (string, error) {
			return sanitizerPrefix + strings.ToUpper(pq.QuoteLiteral(v)) + sanitizerSuffix, nil
		},
	}}
}

// sameMemory reports whether 2 strings have the same bytes in memory.
func sameMemory(a, b string) bool {
	return len(a) == len(b) && unsafe.StringData(a) == unsafe.StringData(b) //nolint:gosec // The addresses are compared and not used.
}

// unchangedInputCases use EscapeString for a value with no quote. EscapeString then returns its input itself.
// A mark on it would mark the raw value, so the hook returns a marked copy of a tainted input. A clean input
// comes back as it is.
func unchangedInputCases() []sanitizerCase {
	const clean = "a-constant-value-that-is-longer-than-32-bytes"
	return []sanitizerCase{{
		name: "escape-string", v: sanitizerPlain, marked: true, check: expectNoFinding,
		query: func(f *sanitizerFixture, v, _ string) (string, error) {
			escaped, err := f.conn.EscapeString(v)
			if err != nil {
				return "", err
			}
			// The test also builds the query from clean constants, for the expected text. In the handler, the
			// value is tainted: the check of the marks of the query fails if it is not.
			if tainted := len(rangesOfString(v)) != 0; escaped != v || sameMemory(escaped, v) == tainted {
				return "", fmt.Errorf("the result %q for the input %q (tainted: %v) is the wrong memory", escaped, v, tainted)
			}
			for _, r := range rangesOfString(v) {
				if r.Marks != 0 {
					return "", fmt.Errorf("the input has the marks %d", r.Marks)
				}
			}
			if constant, err := f.conn.EscapeString(clean); err != nil || !sameMemory(constant, clean) {
				return "", fmt.Errorf("the result for a clean value is not the value itself (error: %w)", err)
			}
			return sanitizerPrefix + "'" + escaped + "'" + sanitizerSuffix, nil
		},
	}}
}

// TestSQLSanitizersSuppressFindings checks that a request value that a SQL sanitizer of lib/pq or pgx made safe
// gives no SQL injection finding, and that the raw value still gives one.
func TestSQLSanitizersSuppressFindings(t *testing.T) {
	for _, group := range []struct {
		name  string
		cases func() []sanitizerCase
	}{
		{"correct", correctUseCases},
		{"ignored-result", ignoredResultCases},
		{"equal-text", equalTextCases},
		{"raw-and-sanitized", rawAndSanitizedCases},
		{"positive-control", positiveControlCases},
		{"transformed", transformedCases},
		{"unchanged-input", unchangedInputCases},
	} {
		t.Run(group.name, func(t *testing.T) {
			if childMode(t) == "" {
				runChild(t, "on", "DD_IAST_REDACTION_ENABLED=false", "DD_IAST_DEDUPLICATION_ENABLED=false",
					"DD_IAST_TRUNCATION_MAX_VALUE=4096", "DD_IAST_MAX_RANGE_COUNT=100", "DD_IAST_VULNERABILITIES_PER_REQUEST=10")
				return
			}
			runSanitizerCases(t, group.cases())
		})
	}
}

// sanitizerSink keeps the result of a sanitizer on the heap for the allocation counts.
var sanitizerSink string

// TestSQLSanitizersWhenOff checks that the hooks of the sanitizers change nothing when taint tracking is off:
// the text and the allocation count of each sanitizer are the ones of a build with no instrumentation (this
// test also runs in such a build, with the same expected values), and no query reports.
func TestSQLSanitizersWhenOff(t *testing.T) {
	if build.Instrumented() && os.Getenv(childModeEnv) == "" {
		runChild(t, "off", "DD_IAST_TAINT_TRACKING_ENABLED=false", "DD_IAST_REDACTION_ENABLED=false")
		return
	}
	if heapranges.Enabled() {
		t.Fatal("taint tracking is on")
	}
	fixture := newSanitizerFixture(t)
	const special, plain = sanitizerSpecial, sanitizerPlain
	if escaped, err := fixture.conn.EscapeString(plain); err != nil || !sameMemory(escaped, plain) {
		t.Errorf("EscapeString of a value with no quote does not return the value itself: %v", err)
	}
	for _, c := range []struct {
		name, value, text string
		allocations       float64
	}{
		{"quote-literal", special, ` E'o''reilly-"double"-back\\slash-0123456789-abcdefghijklmnop'`, 3},
		{"quote-literal", plain, "'" + plain + "'", 1},
		{"quote-identifier", special, `"o'reilly-""double""-back\slash-0123456789-abcdefghijklmnop"`, 2},
		{"quote-identifier", plain, `"` + plain + `"`, 1},
		{"buffer-quote-identifier", special, `"o'reilly-""double""-back\slash-0123456789-abcdefghijklmnop"`, 3},
		{"buffer-quote-identifier", plain, `"` + plain + `"`, 2},
		{"identifier-sanitize", special, `"o'reilly-""double""-back\slash-0123456789-abcdefghijklmnop"`, 2},
		{"identifier-sanitize", plain, `"` + plain + `"`, 1},
		{"identifier-sanitize-two-parts", special, `"public"."o'reilly-""double""-back\slash-0123456789-abcdefghijklmnop"`, 4},
		{"identifier-sanitize-two-parts", plain, `"public"."` + plain + `"`, 3},
		{"escape-string", special, `'o''reilly-"double"-back\slash-0123456789-abcdefghijklmnop'`, 2},
		{"escape-string", plain, "'" + plain + "'", 1},
	} {
		var sanitizer sqlSanitizer
		for _, s := range sqlSanitizers {
			if s.name == c.name {
				sanitizer = s
			}
		}
		text, err := sanitizer.safe(fixture, c.value)
		if err != nil || text != c.text {
			t.Errorf("%s(%q) = %q, %v, want %q", c.name, c.value, text, err, c.text)
		}
		if raceDetector() {
			// The race detector changes the allocations.
			continue
		}
		allocations := testing.AllocsPerRun(100, func() { sanitizerSink, _ = sanitizer.safe(fixture, c.value) })
		if allocations != c.allocations {
			t.Errorf("%s(%q): %v allocations, want %v", c.name, c.value, allocations, c.allocations)
		}
	}
	if !build.Instrumented() {
		return
	}
	var cases []sanitizerCase
	for _, s := range sqlSanitizers {
		cases = append(cases, sanitizerCase{
			name: s.name, v: special, check: expectNoFinding,
			query: func(f *sanitizerFixture, v, _ string) (string, error) {
				text, err := s.safe(f, v)
				query := sanitizerPrefix + v + " AND d = " + text + sanitizerSuffix
				if err == nil && len(rangesOfString(query)) != 0 {
					err = errors.New("the query has a tainted range")
				}
				return query, err
			},
		})
	}
	runSanitizerCases(t, cases)
}

// TestRootModuleHasNoDriver checks that the root module does not require the SQL drivers whose sanitizers it
// recognizes, and that no package of the root module imports them.
func TestRootModuleHasNoDriver(t *testing.T) {
	const root = "../.."
	drivers := []string{"github.com/lib/pq", "github.com/jackc/pgx"}
	module, err := os.ReadFile(root + "/go.mod")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "list", "-deps", "-test", "./...")
	cmd.Dir = root
	packages, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	if !strings.Contains(string(packages), "github.com/DataDog/dd-iast-go/instrumentation/pq\n") {
		t.Fatal("the package list of the root module is incomplete")
	}
	for _, driver := range drivers {
		if strings.Contains(string(module), driver) {
			t.Errorf("the go.mod file of the root module names %s", driver)
		}
		for _, pkg := range strings.Split(string(packages), "\n") {
			if pkg == driver || strings.HasPrefix(pkg, driver+"/") {
				t.Errorf("the root module imports %s", pkg)
			}
		}
	}
}
