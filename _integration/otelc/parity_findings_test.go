// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package otelc_test

import (
	"bufio"
	"bytes"
	"crypto/des" //nolint:gosec // Deliberately exercise weak cipher detection.
	"crypto/md5" //nolint:gosec // Deliberately exercise weak hash detection.
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/build"
)

var updateParityFindings = flag.Bool("update-parity-findings", false, "write the golden of the findings of each scenario")

const (
	parityGolden    = "tool-parity-findings.golden"
	parityUpdateEnv = "IAST_UPDATE_PARITY_FINDINGS"
)

// parityScenario is 1 request whose handler must give 1 finding or more.
type parityScenario struct {
	name string
	// golden is the golden file of the findings of the scenario. Empty is the file of the scenarios that each
	// build has.
	golden string
	// request returns the request to send. value is a value that only this scenario uses.
	request func(t *testing.T, value string) request
	handle  func(r *http.Request, sink func(query string)) error
}

// parityScenarios returns the scenarios whose findings the 2 tools must report in the same way: each source of
// request data, each family of propagation hooks, and each type of vulnerability. A change that adds a
// source, a sink or a family of hooks adds its scenario here.
func parityScenarios() []parityScenario {
	var scenarios []parityScenario
	for _, kind := range sourceKinds {
		scenarios = append(scenarios, parityScenario{
			name:    "source/" + kind.name,
			request: func(_ *testing.T, value string) request { return kind.request(value) },
			handle: func(r *http.Request, sink func(string)) error {
				value, err := kind.read(r)
				sink(value)
				return err
			},
		})
	}
	for _, read := range []string{"form-value", "post-form-value", "direct", "values-get", "file"} {
		scenarios = append(scenarios, parityScenario{
			name: "multipart/" + read,
			request: func(t *testing.T, value string) request {
				r, _ := multipartRequest(t, "/", formPart{name: "field", content: value}, formPart{name: "upload", file: "upload.txt", content: "file-of-" + value})
				return r
			},
			handle: func(r *http.Request, sink func(string)) error {
				value, err := formReads[read](r)
				sink(value)
				return err
			},
		})
	}
	// The value is in the query string, or in the first line of the body.
	add := func(name string, body bool, handle func(r *http.Request, sink func(string)) error) {
		scenario := parityScenario{name: name, handle: handle, request: func(_ *testing.T, value string) request { return request{target: "/?v=" + value} }}
		if body {
			scenario.request = func(_ *testing.T, value string) request {
				return request{method: http.MethodPost, target: "/", contentType: "text/plain", body: strings.NewReader(value + "\nsecond-line-of-" + value)}
			}
		}
		scenarios = append(scenarios, scenario)
	}
	fromQuery := func(transform func(v string) string) func(r *http.Request, sink func(string)) error {
		return func(r *http.Request, sink func(string)) error {
			sink(transform(r.URL.Query().Get("v")))
			return nil
		}
	}
	add("runtime/concatenation and conversion", false, fromQuery(func(v string) string { return string(append([]byte("<"+v), '>')) }))
	add("fmt/Sprintf", false, fromQuery(func(v string) string { return fmt.Sprintf("%s|%q|%x", v, v, v[:4]) }))
	add("strings/Builder and ToUpper", false, fromQuery(func(v string) string {
		var b strings.Builder
		b.WriteString(v)
		b.WriteString("|" + strings.ToUpper(v))
		return b.String()
	}))
	add("bytes/Buffer and Join", false, fromQuery(func(v string) string {
		var b bytes.Buffer
		b.Write(bytes.Join([][]byte{[]byte(v), []byte(v[:3])}, []byte("+")))
		return b.String()
	}))
	add("strconv and net/url", false, fromQuery(func(v string) string { return strconv.Quote(v) + url.QueryEscape(v+" /") }))
	// The same 2 scenarios run with the implementation of encoding/json that the build has.
	document := func(_ *testing.T, value string) request {
		body := `{"name":"` + value + `","note":"a\tnote of ` + value + `","tags":["x"]}`
		return request{method: http.MethodPost, target: "/", contentType: "application/json", body: strings.NewReader(body)}
	}
	scenarios = append(scenarios,
		parityScenario{name: "json/Decoder.Decode", request: document, handle: func(r *http.Request, sink func(string)) error {
			var decoded struct{ Name, Note string }
			err := json.NewDecoder(r.Body).Decode(&decoded)
			sink(decoded.Name + "|" + decoded.Note)
			return err
		}},
		parityScenario{name: "json/Unmarshal", request: document, handle: func(r *http.Request, sink func(string)) error {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				return err
			}
			var decoded map[string]any
			err = json.Unmarshal(raw, &decoded)
			name, _ := decoded["name"].(string)
			note, _ := decoded["note"].(string)
			sink(name + "|" + note)
			return err
		}},
	)
	add("readers/bufio lines", true, func(r *http.Request, sink func(string)) error {
		reader := bufio.NewReaderSize(r.Body, 16)
		first, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		rest, err := io.ReadAll(reader)
		sink(first[:len(first)-1] + "/" + string(rest))
		return err
	})
	add("readers/strings.Reader and bytes.Reader", false, fromQuery(func(v string) string {
		// A range is on heap memory only.
		parityBuffer = make([]byte, 16)
		n, _ := strings.NewReader(v).Read(parityBuffer[:8])
		m, _ := bytes.NewReader([]byte(v)).ReadAt(parityBuffer[8:], 2)
		return string(parityBuffer[:n]) + "/" + string(parityBuffer[8:8+m])
	}))
	add("command injection", false, func(r *http.Request, _ func(string)) error {
		return exec.Command("echo", r.URL.Query().Get("v")).Run() //nolint:gosec // Deliberately exercise command injection detection.
	})
	add("weak hash", false, func(r *http.Request, _ func(string)) error {
		_ = md5.Sum([]byte(r.URL.Query().Get("v"))) //nolint:gosec // Deliberately exercise weak hash detection.
		return nil
	})
	add("weak cipher", false, func(*http.Request, func(string)) error {
		_, err := des.NewCipher([]byte("8 bytes!")) //nolint:gosec // Deliberately exercise weak cipher detection.
		return err
	})
	// These scenarios are the last ones: the value of each other scenario is the same in each build.
	return append(scenarios, jsonV2ParityScenarios(document)...)
}

var parityBuffer []byte

// TestToolParityOfFindings checks that each scenario gives 1 finding or more, and that the findings are the
// findings of the golden file: the type, the file and the line of the location, the evidence
// with its tainted parts, and the source of each tainted part. CI runs the test with the 2 tools, and the
// golden file is the same for both: the 2 tools give the same findings.
func TestToolParityOfFindings(t *testing.T) {
	if childMode(t) == "" {
		env := []string{"DD_IAST_REDACTION_ENABLED=false", "DD_IAST_DEDUPLICATION_ENABLED=false", "DD_IAST_STACK_TRACE_ENABLED=false"}
		if *updateParityFindings {
			env = append(env, parityUpdateEnv+"=1")
		}
		runChild(t, "on", env...)
		return
	}
	echo, err := exec.LookPath("echo")
	if err != nil {
		t.Fatal(err)
	}
	db := sourcesDB(t)
	scenarios := parityScenarios()
	var failed problems
	handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-Case")
		tagCase(r, name)
		for _, scenario := range scenarios {
			if scenario.name == name {
				if err := scenario.handle(r, func(query string) { runQuery(r.Context(), db, query) }); err != nil {
					failed.add("%s: %v", name, err)
				}
				return
			}
		}
		failed.add("unknown scenario %q", name)
	})
	mux := http.NewServeMux()
	mux.Handle("/", handler)
	mux.Handle("/users/{id}", handler)
	a := startAgent(t, true)
	tr := transports(t, mux)[0]
	for i, scenario := range scenarios {
		r := scenario.request(t, fmt.Sprintf("parity-value-%02d", i))
		if r.headers == nil {
			r.headers = map[string]string{}
		}
		r.headers["X-Case"] = scenario.name
		tr.do(t, r)
	}
	failed.check(t)
	sent := a.finishedSpans(t)
	lines := make(map[string][]string)
	for _, scenario := range scenarios {
		event, _ := spanOf(t, sent, scenario.name).event(t)
		if len(event.Vulnerabilities) == 0 {
			t.Errorf("%s: no finding with %s", scenario.name, build.Tool())
		}
		var findings []string
		for _, vulnerability := range event.Vulnerabilities {
			location := "no location"
			if at := vulnerability.Location; at != nil {
				location = fmt.Sprintf("%s:%d", filepath.Base(at.Path), at.Line)
			}
			evidence := "no evidence"
			if vulnerability.Evidence != nil {
				text, parts := evidenceOf(event, vulnerability)
				// The path of the command is not the same on each machine.
				evidence = fmt.Sprintf("%q %q", vulnerability.Evidence.Value, strings.Replace(text, echo, "echo", 1))
				for _, part := range parts {
					evidence += fmt.Sprintf(" {%q from %v %q %q}", part.value, part.origin, part.name, part.source)
				}
			}
			findings = append(findings, fmt.Sprintf("%s\t%v\t%s\t%s", scenario.name, vulnerability.Type, location, evidence))
		}
		sort.Strings(findings)
		golden := scenario.golden
		if golden == "" {
			golden = parityGolden
		}
		lines[golden] = append(lines[golden], findings...)
	}
	for golden, findings := range lines {
		got := strings.Join(findings, "\n") + "\n"
		path := filepath.Join("testdata", golden)
		if os.Getenv(parityUpdateEnv) != "" {
			if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path) //nolint:gosec // The path is a fixed test input.
		if err != nil {
			t.Fatal(err)
		}
		wanted := strings.Split(string(want), "\n")
		for i, line := range strings.Split(got, "\n") {
			if i >= len(wanted) || line != wanted[i] {
				t.Fatalf("%s, %s: finding %d: %s\nwant: %s", build.Tool(), golden, i+1, line, strings.Join(wanted[min(i, len(wanted)):min(i+1, len(wanted))], ""))
			}
		}
		if len(wanted) != len(findings)+1 {
			t.Fatalf("%s, %s: %d findings, want %d", build.Tool(), golden, len(findings), len(wanted)-1)
		}
	}
}
