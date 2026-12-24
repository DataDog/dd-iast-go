// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/instrumentation/httptrace"

	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
	"github.com/DataDog/dd-iast-go/internal/taint/owner"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
	sourcescontrol "github.com/DataDog/dd-iast-go/internal/taint/sources/testcontrol"
)

var updateWrapperBehavior = flag.Bool("update-wrapper-behavior", false, "write the behavior goldens of all the wrappers; the build must not be instrumented")

// wrapperStop is 1 way to turn the wrappers of a family off.
type wrapperStop struct {
	reason string
	stop   func()
	// logged is a part of the log line of each start check that fails.
	logged []string
}

// wrapperFamily is the set of wrappers that the same start checks turn on and off.
type wrapperFamily struct {
	name string
	// golden is the file of testdata with the table that a build with no instrumentation made.
	golden string
	// lines is the smallest number of lines of the table.
	lines int
	// table calls the wrapped functions, and returns 1 line for each call: its results, its panic, and the reads
	// and callbacks that it made. The operands have the labels of the fixture. pace runs after each script.
	table func(f fixture, pace func()) string
	ready func() bool
	// tainted reports whether the wrappers give ranges now.
	tainted func(f fixture) bool
	stops   []wrapperStop
	// present reports whether the build has the wrappers. Nil is for wrappers that each build has.
	present func() bool
	// pace returns the function that runs after each script of the table. Nil is a wait of 12 ms.
	pace func(t *testing.T) func()
}

func disabled(name, reason string) string {
	return name + " taint propagation disabled: " + reason
}

// startFailures returns the 2 start checks that a knob can fail for the wrappers of the named packages.
func startFailures(restart func(failure string), fields map[string]string) []wrapperStop {
	layout := wrapperStop{reason: "layout", stop: func() { restart("layout") }}
	minor := wrapperStop{reason: "minor", stop: func() { restart("minor") }}
	for name, structure := range fields {
		layout.logged = append(layout.logged, disabled(name, "the fields of "+structure+" changed"))
		minor.logged = append(minor.logged, disabled(name, "unsupported Go version go1.25.0"))
	}
	return []wrapperStop{layout, minor}
}

var (
	readerFields = map[string]string{"bufio": "bufio.Reader", "bytes.Reader": "bytes.Reader", "strings.Reader": "strings.Reader"}
	textFields   = map[string]string{"strings": "strings.Builder", "bytes": "bytes.Buffer"}
)

func restartText(failure string) {
	knobs.RestartStrings(failure)
	knobs.RestartBytes(failure)
}

// wrapperFamilies lists every family of wrappers of standard library functions. A change that adds wrappers
// adds 1 entry here, with its table.
var wrapperFamilies = []wrapperFamily{
	{
		name: "fmt", golden: "fmt-behavior.golden", lines: 200,
		table: func(f fixture, _ func()) string { return fmtBehavior(f.value) },
		ready: func() bool { return knobs.FmtReady() },
		tainted: func(f fixture) bool {
			return f.mask(fmt.Sprintf("%x", f.value)) == repeat("A", 8)+"...."+repeat("B", 10)
		},
		stops: startFailures(func(failure string) { knobs.RestartFmt(failure) }, map[string]string{"fmt": "the fmt printer"}),
	},
	{
		name: "strings-bytes", golden: "strings-bytes-behavior.golden", lines: 1000,
		table:   func(f fixture, _ func()) string { return textBehavior(f.value) },
		ready:   func() bool { return knobs.StringsReady() && knobs.BytesReady() },
		tainted: func(f fixture) bool { return f.mask(strings.ToUpper(f.value)) == "AAAA..BBBBB" },
		stops:   startFailures(restartText, textFields),
	},
	{
		name: "strconv-url", golden: "strconv-url-behavior.golden", lines: 150,
		table: func(f fixture, _ func()) string { return transformBehavior(f.value) },
		ready: func() bool { return knobs.StrconvReady() && knobs.URLReady() },
		tainted: func(f fixture) bool {
			return f.mask(strconv.Quote(f.last)) == ".BBBBB." && strings.Contains(f.mask(url.QueryEscape(f.last)), "B")
		},
		stops: []wrapperStop{{
			reason: "minor",
			stop: func() {
				knobs.RestartStrconv("minor")
				knobs.RestartURL("minor")
			},
			logged: []string{disabled("strconv", "unsupported Go version go1.25.0"), disabled("net/url", "unsupported Go version go1.25.0")},
		}},
	},
	{
		// Go 1.26 builds the first implementation of encoding/json, and Go 1.27 builds the second one, or the
		// first one with GOEXPERIMENT=nojsonv2.
		name: "json", golden: "json-behavior.golden", lines: 2000, present: firstJSON,
		table: func(f fixture, pace func()) string { return jsonBehavior(f.b, pace) },
		ready: func() bool { return knobs.JSONReady() }, tainted: jsonTainted, pace: jsonPace,
		stops: startFailures(func(failure string) { knobs.RestartJSON(failure) }, map[string]string{"encoding/json": "json.Decoder"}),
	},
	{
		name: "json-v2", golden: "json-behavior-v2.golden", lines: 2000, present: func() bool { return !firstJSON() },
		table: func(f fixture, pace func()) string { return jsonBehavior(f.b, pace) },
		ready: func() bool { return knobs.JSONReady() }, tainted: jsonTainted, pace: jsonPace,
		stops: startFailures(func(failure string) { knobs.RestartJSON(failure) }, map[string]string{"encoding/json/v2": "json.Decoder or of jsontext.Decoder"}),
	},
	{
		name: "readers", golden: "reader-behavior.golden", lines: 500,
		table:   func(f fixture, pace func()) string { return readerBehavior(f.b, f.value, pace) },
		ready:   allReadersReady,
		tainted: readersGiveRanges,
		stops:   startFailures(func(failure string) { knobs.RestartReaders(failure) }, readerFields),
	},
	{
		// ReadString joins the parts of a long line in a strings.Builder: the wrappers of 2 packages work in 1 call.
		name: "readstring", golden: "readstring-behavior.golden", lines: 90,
		table: func(f fixture, pace func()) string { return readStringBehavior(f, pace) },
		ready: func() bool { return allReadersReady() && knobs.StringsReady() },
		tainted: func(f fixture) bool {
			var calls strings.Builder
			source := &behaviorSource{data: behaviorText(), label: f.b, steps: []string{"all"}, calls: &calls}
			line, _ := bufio.NewReaderSize(source, 64).ReadString('\n')
			return line == "first line\n" && f.mask(line) == repeat("B", len(line))
		},
		stops: startFailures(func(failure string) {
			knobs.RestartReaders(failure)
			knobs.RestartStrings(failure)
		}, map[string]string{"bufio": "bufio.Reader", "strings": "strings.Builder"}),
	},
	{
		name: "multipart", golden: "multipart-behavior.golden", lines: 49,
		table:   multipartBehavior,
		ready:   sourcescontrol.MultipartReady,
		tainted: formValueHasItsOrigin,
		stops: []wrapperStop{{
			reason: "minor", stop: func() { sourcescontrol.RestartMultipart("go1.25.0") },
			logged: []string{"mime/multipart form sources disabled: unsupported Go version go1.25.0"},
		}},
	},
	{
		name: "readall", golden: "readall-behavior.golden", lines: 35,
		table: func(f fixture, pace func()) string { return readAllBehavior(f, pace) },
		ready: func() bool { return knobs.Ready() },
		tainted: func(f fixture) bool {
			result, err := io.ReadAll(&scripted{data: payload(2048), label: f.b, repeat: read{size: 300}})
			kept = append(kept, result)
			covered := uint32(0)
			for _, r := range rangesOf(result) {
				if r.Off != covered {
					break
				}
				covered += r.Len
			}
			return err == nil && len(result) == 2048 && covered == 2048
		},
		stops: []wrapperStop{{
			reason: "self-test", stop: func() { knobs.FailSelfTest() },
			logged: []string{disabled("io.ReadAll", "self-test: a result of several chunks lost its ranges")},
		}},
	},
}

// jsonPace returns the wait of the JSON table: the worker of the range store must take back the records of
// each operation, and a collection after each group of operations keeps the garbage of the table small.
func jsonPace(t *testing.T) func() {
	operations := 0
	return func() {
		if operations++; operations%64 == 0 {
			collectThenWaitForRangeStore(t)
			return
		}
		waitForRangeStore(t)
	}
}

func allReadersReady() bool {
	bufio, bytes, strings := knobs.ReadersReady()
	return bufio && bytes && strings
}

// readersGiveRanges reports whether a copy of the buffer of bufio, and the reads of a strings.Reader and of a
// bytes.Reader, have the ranges of their source.
func readersGiveRanges(f fixture) bool {
	p := make([]byte, 32)
	kept = append(kept, p)
	var calls strings.Builder
	source := &behaviorSource{data: behaviorText(), label: f.b, steps: []string{"all"}, calls: &calls}
	if n, _ := bufio.NewReaderSize(source, 64).Read(p[:6]); n != 6 || f.mask(bytesText(p[:6])) != "BBBBBB" {
		return false
	}
	if n, _ := strings.NewReader(f.value).Read(p[:4]); n != 4 || f.mask(bytesText(p[:4])) != "AAAA" {
		return false
	}
	copied := []byte(f.last)
	kept = append(kept, copied)
	n, _ := bytes.NewReader(copied).ReadAt(p[:5], 0)
	return n == 5 && f.mask(bytesText(p[:5])) == "BBBBB"
}

// outcomeOf returns the result of a call, or the value of its panic.
func outcomeOf(call func() string) (result string) {
	defer func() {
		if value := recover(); value != nil {
			result = fmt.Sprintf("panic: %v", value)
		}
	}()
	return call()
}

// shown returns a short form of a long text: its size and the start of its hash.
func shown(text string) string {
	if len(text) <= 64 {
		return fmt.Sprintf("%q", text)
	}
	sum := sha256.Sum256([]byte(text))
	return fmt.Sprintf("%d bytes %x", len(text), sum[:8])
}

// transformBehavior calls each function of strconv and of net/url that has a hook, or that calls a hooked
// function, with each operand. It returns 1 line for each call: the function, the operand, and its results or
// its panic.
func transformBehavior(value string) string {
	operands := []string{
		value, "", "plain", "a b/c?d=e&f", "a%20b+c%2Fd", "100%", "%zz", "%e9", "\xff\xfe", strconv.Quote(value), "`raw " + value + "`", `"cut`, `'é'`, `"\u00e9\n\x00"`,
		strings.Repeat(value, 40),
	}
	functions := []struct {
		name string
		call func(operand string) string
	}{
		{"Quote", strconv.Quote},
		{"QuoteToASCII", strconv.QuoteToASCII},
		{"QuoteToGraphic", strconv.QuoteToGraphic},
		{"AppendQuote", func(s string) string { return string(strconv.AppendQuote([]byte("<"), s)) }},
		{"AppendQuoteToASCII", func(s string) string { return string(strconv.AppendQuoteToASCII(make([]byte, 2, 4), s)) }},
		{"AppendQuoteToGraphic", func(s string) string { return string(strconv.AppendQuoteToGraphic(nil, s)) }},
		{"Unquote", func(s string) string {
			unquoted, err := strconv.Unquote(s)
			return fmt.Sprintf("%s %v", shown(unquoted), err)
		}},
		{"QuotedPrefix", func(s string) string {
			prefix, err := strconv.QuotedPrefix(s + " rest")
			return fmt.Sprintf("%s %v", shown(prefix), err)
		}},
		{"QueryEscape", url.QueryEscape},
		{"PathEscape", url.PathEscape},
		{"QueryUnescape", func(s string) string {
			unescaped, err := url.QueryUnescape(s)
			return fmt.Sprintf("%s %v", shown(unescaped), err)
		}},
		{"PathUnescape", func(s string) string {
			unescaped, err := url.PathUnescape(s)
			return fmt.Sprintf("%s %v", shown(unescaped), err)
		}},
		{"ParseQuery", func(s string) string {
			values, err := url.ParseQuery("k=" + s + "&" + s + "=v")
			return fmt.Sprintf("%s %v", shown(values.Encode()), err)
		}},
		{"URL", func(s string) string {
			parsed, err := url.Parse("http://host/" + s + "?q=" + s)
			if err != nil {
				return "error: " + err.Error()
			}
			return fmt.Sprintf("%s %s %s", shown(parsed.Path), shown(parsed.EscapedPath()), shown(parsed.String()))
		}},
	}
	var lines strings.Builder
	for _, function := range functions {
		for _, operand := range operands {
			result := outcomeOf(func() string { return function.call(operand) })
			fmt.Fprintf(&lines, "%s\t%s\t%s\n", function.name, shown(operand), shown(result))
		}
	}
	return lines.String()
}

// innerSteps returns the scripts of the inner reader of the tables below, for reads of about size bytes. See
// behaviorSource.
func innerSteps(size int) [][]string {
	n, part := fmt.Sprint(size), fmt.Sprint(size/4+1)
	return [][]string{{"all"}, {part}, {n, "0", "0", part}, {n, "fail", "all"}, {n, "panic", "all"}, {n, "negative", "all"}, {n, "over", "all"}}
}

// readStringBehavior reads lines with ReadString from readers with a small and a large buffer, and returns 1
// line for each call: the text, the error or the panic, and the calls of the inner reader.
func readStringBehavior(f fixture, pace func()) string {
	var lines strings.Builder
	for _, size := range []int{16, 64} {
		for _, steps := range innerSteps(20) {
			var calls strings.Builder
			reader := bufio.NewReaderSize(&behaviorSource{data: behaviorText(), label: f.b, steps: steps, calls: &calls}, size)
			for call := range 7 {
				calls.Reset()
				result := outcomeOf(func() string {
					line, err := reader.ReadString('\n')
					return fmt.Sprintf("%q %v", line, err)
				})
				fmt.Fprintf(&lines, "ReadString %d, inner %s\tcall %d\t%s\tinner:%s\n", size, strings.Join(steps, " "), call, result, calls.String())
			}
			pace()
		}
	}
	return lines.String()
}

// readAllBehavior reads contents of several sizes with io.ReadAll, and returns 1 line for each call: the
// result, the error or the panic, and the calls of the inner reader.
func readAllBehavior(f fixture, pace func()) string {
	var lines strings.Builder
	for _, size := range []int{0, 10, 512, 513, 5000} {
		for _, steps := range innerSteps(600) {
			var calls strings.Builder
			source := &behaviorSource{data: payload(size), label: f.b, steps: steps, calls: &calls}
			result := outcomeOf(func() string {
				data, err := io.ReadAll(source)
				kept = append(kept, data)
				return fmt.Sprintf("%s %v", shown(string(data)), err)
			})
			fmt.Fprintf(&lines, "ReadAll of %d bytes, inner %s\t%s\tinner:%s\n", size, strings.Join(steps, " "), result, calls.String())
			pace()
		}
	}
	return lines.String()
}

const formBoundary = "boundary-of-the-behavior-table"

// formPart is a part of a multipart form: a field with a value, or a file when it has a file name.
type formPart struct{ name, file, content string }

func formBody(parts ...formPart) []byte {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.SetBoundary(formBoundary); err != nil {
		panic(err)
	}
	for _, part := range parts {
		var err error
		switch {
		case part.file != "":
			var file io.Writer
			if file, err = writer.CreateFormFile(part.name, part.file); err == nil {
				_, err = io.WriteString(file, part.content)
			}
		case part.name == "":
			var plain io.Writer
			if plain, err = writer.CreatePart(nil); err == nil {
				_, err = io.WriteString(plain, part.content)
			}
		default:
			err = writer.WriteField(part.name, part.content)
		}
		if err != nil {
			panic(err)
		}
	}
	if err := writer.Close(); err != nil {
		panic(err)
	}
	return body.Bytes()
}

// formResult returns the fields and the files of a form in the order of their names.
func formResult(form *multipart.Form, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	defer func() { _ = form.RemoveAll() }()
	var result []string
	for name, values := range form.Value {
		var texts []string
		for _, value := range values {
			kept = append(kept, []byte(value))
			texts = append(texts, shown(value))
		}
		result = append(result, fmt.Sprintf("%s=[%s]", name, strings.Join(texts, " ")))
	}
	for name, headers := range form.File {
		for i, header := range headers {
			content := "cannot open"
			if file, err := header.Open(); err == nil {
				data, err := io.ReadAll(file)
				_ = file.Close()
				content = fmt.Sprintf("%s %v", shown(string(data)), err)
			}
			result = append(result, fmt.Sprintf("%s[%d]=file %q of %d bytes: %s", name, i, header.Filename, header.Size, content))
		}
	}
	sort.Strings(result)
	return strings.Join(result, "; ")
}

// multipartBehavior reads forms with (*multipart.Reader).ReadForm, and returns 1 line for each call: the
// fields and the files of the form, the error or the panic, and the calls of the inner reader.
func multipartBehavior(f fixture, pace func()) string {
	large := strings.Repeat("a large value. ", 400)
	fields := formBody(formPart{name: "a", content: "first"}, formPart{name: "b", content: "second value"}, formPart{name: "a", content: "third"}, formPart{name: "empty"})
	forms := []struct {
		name      string
		body      []byte
		maxMemory int64
	}{
		{"fields", fields, 1 << 20},
		{"large field", formBody(formPart{name: "large", content: large}, formPart{name: "after", content: "small"}), 1 << 20},
		{"file in memory", formBody(formPart{name: "field", content: "value"}, formPart{name: "upload", file: "a.txt", content: large[:2000]}), 1 << 20},
		{"file on disk", formBody(formPart{name: "upload", file: "b.txt", content: large}, formPart{name: "field", content: "value"}), 100},
		{"part with no name", formBody(formPart{content: "skipped"}, formPart{name: "field", content: "value"}), 1 << 20},
		{"cut body", fields[:len(fields)-40], 1 << 20},
		{"no form", []byte("this is not a multipart form"), 1 << 20},
	}
	var lines strings.Builder
	for _, form := range forms {
		for _, steps := range innerSteps(300) {
			var calls strings.Builder
			source := &behaviorSource{data: form.body, label: f.body, steps: steps, calls: &calls}
			result := outcomeOf(func() string { return formResult(multipart.NewReader(source, formBoundary).ReadForm(form.maxMemory)) })
			fmt.Fprintf(&lines, "ReadForm of %s, inner %s\t%s\tinner:%s\n", form.name, strings.Join(steps, " "), result, calls.String())
			pace()
		}
	}
	return lines.String()
}

// formValueHasItsOrigin reports whether a field of a form, read from bytes that have the label of the body of
// the request, has the multipart origin and the name of the field.
func formValueHasItsOrigin(f fixture) bool {
	var calls strings.Builder
	source := &behaviorSource{data: formBody(formPart{name: "field", content: "the value of the field"}), label: f.body, steps: []string{"all"}, calls: &calls}
	form, err := multipart.NewReader(source, formBoundary).ReadForm(1 << 20)
	if err != nil || len(form.Value["field"]) != 1 {
		return false
	}
	value := form.Value["field"][0]
	kept = append(kept, []byte(value))
	segments := owner.Attribute(f.ctx, stringData(value), uintptr(len(value)), nil)
	return len(segments) == 1 && int(segments[0].Range.Len) == len(value) && segments[0].Known &&
		segments[0].Source.Origin == constants.OriginHttpRequestMultipartParameter && segments[0].Source.Name == "field"
}

// waitForFixture is newFixture with no failure when a label is refused: the self-tests of the hooks use label
// records when the process starts, and the runtime frees them some time later. The function tries again until
// the values of a new request get their labels.
func waitForFixture() (f fixture, finish func(), ok bool) {
	source := func(ctx context.Context, origin constants.Origin, name, text string) (string, heapranges.Origin, bool) {
		value := append([]byte(nil), text...)
		kept = append(kept, value)
		if !owner.AddSource(ctx, bytesData(value), uintptr(len(value)), heapranges.Immutable, origin, name, text) {
			return "", 0, false
		}
		ranges := rangesOf(value)
		return bytesText(value), ranges[0].Origin, len(ranges) == 1
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		_, r, finish, _ := httptrace.BeforeHandle(nil, httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil))
		f = fixture{ctx: r.Context()}
		var labelled [3]bool
		_, f.body, labelled[0] = source(f.ctx, constants.OriginHttpRequestBody, "", "body")
		f.first, f.a, labelled[1] = source(f.ctx, constants.OriginHttpRequestParameter, "a", "a\"é")
		f.last, f.b, labelled[2] = source(f.ctx, constants.OriginHttpRequestParameter, "b", "😀z")
		f.value = f.first + "\n\x00" + f.last
		if heapranges.GoroutineOwner() != heapranges.NoOwner && labelled == [3]bool{true, true, true} && f.mask(f.value) == "AAAA..BBBBB" {
			return f, finish, true
		}
		finish()
		if time.Now().After(deadline) {
			return f, func() {}, false
		}
		runtime.GC()
	}
}

// eventually runs a check that needs free label records until it passes, for 20 seconds at most. The self-tests
// of the hooks use records when the process starts, and the runtime frees them some time after a garbage
// collection.
func eventually(check func() bool) bool {
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(12 * time.Millisecond) {
		if check() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		runtime.GC()
	}
}

// TestWrappersKeepBehavior compares, for each family of wrappers, the results, the errors, the panics, and the
// reads and callbacks of the wrapped functions with a table that a build with no instrumentation made. In an
// instrumented build the operands are tainted, so each wrapper does its range work. The table is also the same
// after each start check that a knob can fail turned the wrappers off.
func TestWrappersKeepBehavior(t *testing.T) {
	compare := func(t *testing.T, family wrapperFamily, when, got string) {
		t.Helper()
		want, err := os.ReadFile(filepath.Join("testdata", family.golden))
		if err != nil {
			t.Fatal(err)
		}
		if lines := strings.Count(got, "\n"); lines < family.lines {
			t.Fatalf("%s: the table has %d lines", when, lines)
		}
		wanted := strings.Split(string(want), "\n")
		for i, line := range strings.Split(got, "\n") {
			if i >= len(wanted) || line != wanted[i] {
				t.Fatalf("%s: line %d: %s\nwant: %s", when, i+1, line, strings.Join(wanted[min(i, len(wanted)):min(i+1, len(wanted))], ""))
			}
		}
	}
	if !build.Instrumented() {
		const text = "a\"é\n\x00😀z"
		for _, family := range wrapperFamilies {
			if family.present != nil && !family.present() {
				continue
			}
			got := family.table(fixture{value: text, last: "😀z"}, func() {})
			if *updateWrapperBehavior {
				if err := os.WriteFile(filepath.Join("testdata", family.golden), []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			compare(t, family, family.name+": no instrumentation", got)
		}
		return
	}
	// Each family has its own process: a start check that failed stays failed, as in an application.
	for _, family := range wrapperFamilies {
		t.Run(family.name, func(t *testing.T) {
			if family.present != nil && !family.present() {
				t.Skip("this build does not have these wrappers")
			}
			if !runChild(t) {
				for _, stop := range family.stops {
					for _, logged := range stop.logged {
						if !strings.Contains(childOutput, logged) {
							t.Errorf("%s: the child did not log %q:\n%s", stop.reason, logged, childOutput)
						}
					}
				}
				return
			}
			mock := mocktracer.Start()
			defer mock.Stop()
			// The runtime gets the records of its labels from a worker that runs each 10 ms, and it drops a label
			// when it has no record. A table writes labels faster than that: each script waits for the worker,
			// so that every wrapper does its range work.
			pace := func() { time.Sleep(12 * time.Millisecond) }
			if family.pace != nil {
				pace = family.pace(t)
			}
			f, finish, ok := waitForFixture()
			defer finish()
			if !ok || !family.ready() || !eventually(func() bool { return family.tainted(f) }) {
				t.Fatal("the wrappers do not work before the checks")
			}
			compare(t, family, "wrappers on", family.table(f, pace))
			for _, stop := range family.stops {
				failures := telemetry.HeapTaintProbeFailures.Load()
				stop.stop()
				if family.ready() || telemetry.HeapTaintProbeFailures.Load() == failures {
					t.Fatalf("%s: wrappers on: %v, %d failures counted", stop.reason, family.ready(), telemetry.HeapTaintProbeFailures.Load()-failures)
				}
				if family.tainted(f) {
					t.Fatalf("%s: the wrappers still give ranges", stop.reason)
				}
				compare(t, family, "wrappers off: "+stop.reason, family.table(f, pace))
			}
		})
	}
}
