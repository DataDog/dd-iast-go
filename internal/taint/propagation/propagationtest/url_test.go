// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/taint/propagation/internal/knobs"
)

func TestURLUnescape(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	ctx, _, finish := sampledRequest(t)
	defer finish()
	if !knobs.URLReady() {
		t.Fatal("the net/url wrappers are off")
	}
	from := sources{}
	// The escape of the space has its first 2 bytes in P and its last byte in Q.
	p, q := from.add(ctx, t, 'P', "p", "a%2"), from.add(ctx, t, 'Q', "q", "0b+c%41")
	secret := from.add(ctx, t, 'S', "password", "0s")
	foreign := otherRequest(t, "0f")
	for _, tc := range []struct {
		name     string
		unescape func(string) (string, error)
		in       string
		text     string
		mask     string
	}{
		{"query", url.QueryUnescape, p + q, "a b cA", "PPQQQQ"},
		{"path", url.PathUnescape, p + q, "a b+cA", "PPQQQQ"},
		{"a clean part", url.QueryUnescape, p + "0-%2B-" + q, "a -+-0b cA", "PP...QQQQQ"},
		{"a sensitive contributor", url.QueryUnescape, p + secret, "a s", "Pps"},
		{"a contributor of another request", url.QueryUnescape, p + foreign, "a f", "P?#"},
	} {
		got, err := tc.unescape(tc.in)
		if err != nil || got != tc.text {
			t.Errorf("%s: %q, %v, want %q", tc.name, got, err, tc.text)
			continue
		}
		if mask := from.mask(got); mask != tc.mask {
			t.Errorf("%s: %q has the mask %s, want %s", tc.name, got, mask, tc.mask)
		}
	}
	if got, err := url.QueryUnescape(p + "zz"); err == nil || got != "" {
		t.Errorf("a wrong escape gives %q, %v", got, err)
	}
	if got, err := url.QueryUnescape("clean%20text"); err != nil || len(stringRanges(got)) != 0 {
		t.Errorf("clean text: %q (%v) has the ranges %+v", got, err, stringRanges(got))
	}
	values, err := url.ParseQuery("k=" + p + q + "&" + q[1:2] + "=v")
	if err != nil || from.mask(values.Get("k")) != "PPQQQQ" || from.mask(values.Get("b")) != "." {
		t.Errorf("ParseQuery: %v (%v), masks %s and %s", values, err, from.mask(values.Get("k")), from.mask(values.Get("b")))
	}

	// A value longer than the scan budget: the output of the bytes after the budget has the unknown origin.
	long := labelledText(t, strings.Repeat("0123456789abcde+", 5000), stringRanges(p)[0].Origin)
	got, err := url.QueryUnescape(long)
	if mask := from.mask(got); err != nil || len(got) != len(long) || mask != repeat("P", 64<<10)+repeat("?", len(long)-64<<10) {
		t.Errorf("QueryUnescape of %d bytes (%v): mask %s...%s", len(long), err, mask[:8], mask[len(mask)-8:])
	}

	done := make(chan string)
	go func() {
		got, _ := url.QueryUnescape(p + q)
		done <- got
	}()
	if got := <-done; from.mask(got) != "PPQQQQ" {
		t.Errorf("goroutine with no request: mask %s", from.mask(got))
	}
}

// TestURLAliasKeepsItsRanges checks that a text with nothing to change, which net/url returns as it is, keeps
// exactly its ranges: the clean bytes between 2 tainted parts stay clean.
func TestURLAliasKeepsItsRanges(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	ctx, _, finish := sampledRequest(t)
	defer finish()
	if !knobs.URLReady() {
		t.Fatal("the net/url wrappers are off")
	}
	from := sources{}
	in := from.add(ctx, t, 'P', "p", "abc") + "-clean-" + from.add(ctx, t, 'Q', "q", "xyz")
	const mask = "PPP.......QQQ"
	if from.mask(in) != mask {
		t.Fatalf("the input has the mask %s", from.mask(in))
	}
	before := stringRanges(in)
	query, queryErr := url.QueryUnescape(in)
	path, pathErr := url.PathUnescape(in)
	for name, got := range map[string]string{"QueryUnescape": query, "PathUnescape": path, "QueryEscape": url.QueryEscape(in), "PathEscape": url.PathEscape(in)} {
		if stringData(got) != stringData(in) || len(got) != len(in) {
			t.Errorf("%s: the result %q is not the input", name, got)
		}
		if from.mask(got) != mask || !reflect.DeepEqual(stringRanges(got), before) {
			t.Errorf("%s: the result has the ranges %+v, want %+v", name, stringRanges(got), before)
		}
	}
	if queryErr != nil || pathErr != nil {
		t.Errorf("errors %v and %v", queryErr, pathErr)
	}
}

func TestURLEscape(t *testing.T) {
	if !runChild(t) {
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	ctx, _, finish := sampledRequest(t)
	defer finish()
	from := sources{}
	p, q := from.add(ctx, t, 'P', "p", "a b/é%"), from.add(ctx, t, 'Q', "q", "c+d e")
	in := p + "-x y-" + q
	for _, tc := range []struct {
		name string
		got  string
		text string
		mask string
	}{
		{"path", url.PathEscape(in), "a%20b%2F%C3%A9%25-x%20y-c+d%20e", repeat("P", 17) + repeat(".", 7) + repeat("Q", 7)},
		{"query", url.QueryEscape(in), "a+b%2F%C3%A9%25-x+y-c%2Bd+e", repeat("P", 15) + repeat(".", 5) + repeat("Q", 7)},
		{"clean text", url.QueryEscape("clean text"), "clean+text", repeat(".", 10)},
	} {
		if tc.got != tc.text {
			t.Errorf("%s: %q, want %q", tc.name, tc.got, tc.text)
		} else if mask := from.mask(tc.got); mask != tc.mask {
			t.Errorf("%s: %q has the mask %s, want %s", tc.name, tc.got, mask, tc.mask)
		}
	}
	// The escaped path of a URL is the path, which net/url escapes.
	location := url.URL{Scheme: "https", Host: "example.com", Path: "/" + q}
	if got := location.EscapedPath(); got != "/c+d%20e" || from.mask(got) != ".QQQQQQQ" {
		t.Errorf("EscapedPath: %q has the mask %s", got, from.mask(got))
	}
}

func TestURLStartChecks(t *testing.T) {
	hooks := []string{"unescape", "escape"}
	const minor = "net/url taint propagation disabled: unsupported Go version go1.25.0"
	if !runChild(t) {
		for _, hook := range hooks {
			if logged := "net/url taint propagation disabled: self-test: the hook of " + hook + " does not work"; strings.Count(childOutput, logged) != 1 {
				t.Errorf("the child logged %q %d times:\n%s", logged, strings.Count(childOutput, logged), childOutput)
			}
		}
		if strings.Count(childOutput, minor) != 1 {
			t.Errorf("the child logged %q %d times:\n%s", minor, strings.Count(childOutput, minor), childOutput)
		}
		return
	}
	mock := mocktracer.Start()
	defer mock.Stop()
	ctx, _, finish := sampledRequest(t)
	defer finish()
	from := sources{}
	value := from.add(ctx, t, 'P', "p", "a%20b c")
	for _, failure := range append(hooks, "minor") {
		failures := telemetry.HeapTaintProbeFailures.Load()
		knobs.RestartURL(failure)
		if knobs.URLReady() || telemetry.HeapTaintProbeFailures.Load() != failures+1 {
			t.Errorf("%s: ready %v, %d failures counted", failure, knobs.URLReady(), telemetry.HeapTaintProbeFailures.Load()-failures)
		}
		unescaped, err := url.QueryUnescape(value)
		escaped := url.QueryEscape(value)
		if err != nil || unescaped != "a b c" || len(stringRanges(unescaped)) != 0 || escaped != "a%2520b+c" || len(stringRanges(escaped)) != 0 {
			t.Errorf("%s: with the wrappers off, %q (%v) has the ranges %+v, and %q has the ranges %+v", failure, unescaped, err, stringRanges(unescaped), escaped, stringRanges(escaped))
		}
	}
	knobs.RestartURL("")
	if unescaped, _ := url.QueryUnescape(value); !knobs.URLReady() || from.mask(unescaped) != "PPPPP" {
		t.Fatal("the net/url wrappers do not work after a start with no failure")
	}
}
