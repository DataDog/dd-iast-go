// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package hash_test

import (
	"context"
	"crypto"
	"crypto/md5"  //nolint:gosec // Deliberately exercise weak hash detection.
	"crypto/sha1" //nolint:gosec // Deliberately exercise weak hash detection.
	"encoding/json"
	"testing"

	"github.com/DataDog/dd-iast-go/iast/crypto/hash"
	"github.com/DataDog/dd-iast-go/internal/build"
	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/spans"
	"github.com/DataDog/dd-iast-go/internal/testutil/linedirective"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/ext"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/mocktracer"
	"github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"
	"github.com/DataDog/dd-trace-go/v2/instrumentation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "golang.org/x/crypto/md4" //nolint:gosec,staticcheck // Deliberately exercise weak hash detection; registers MD4.
)

const fixturePath = "/path/to/file.go"

func init() {
	config.Enabled = true
	config.RequestSamplingPct = 100
	config.StackTraceEnabled = true
}

func TestMD5(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("the build is not instrumented, use `go tool orchestrion go test` or `scripts/otelc-test.sh` to run this test suite")
	}

	mockTracer := mocktracer.Start()
	t.Cleanup(mockTracer.Stop)

	assert.Equal(t,
		[md5.Size]byte{0x5d, 0x41, 0x40, 0x2a, 0xbc, 0x4b, 0x2a, 0x76, 0xb9, 0x71, 0x9d, 0x91, 0x10, 0x17, 0xc5, 0x92},
		indirectCall1(md5.Sum, []byte("hello")))

	spanList := mockTracer.FinishedSpans()
	require.Len(t, spanList, 1)
	assert.InDelta(t, 1.0, spanList[0].Tag(spans.SpanTagEnabled), 0)
	var event model.Event
	require.NoError(t, json.Unmarshal([]byte(spanList[0].Tag(spans.SpanTagJson).(string)), &event))
	require.Equal(t, "vulnerability", spanList[0].OperationName())
	require.Equal(t, "vulnerability", spanList[0].Tag(ext.SpanType))
	require.Len(t, event.Vulnerabilities, 1)
	require.NotNil(t, event.Vulnerabilities[0].Location)
	path := event.Vulnerabilities[0].Location.Path
	require.Truef(t, linedirective.PathMatches(path, fixturePath), "path %q", path)
	assert.Equal(t,
		&model.Event{
			Vulnerabilities: []model.Vulnerability{
				model.NewVulnerability(
					constants.VulnerabilityTypeWeakHash,
					model.NewEvidenceString("MD5"),
					&model.Location{
						SpanID:  spanList[0].Context().SpanID(),
						StackID: spanList[0].Tag("_dd.stack").(map[string][]*instrumentation.StackTrace)["vulnerability"][0].ID,
						Path:    path,
						Line:    1337,
						Method:  "github.com/DataDog/dd-iast-go/iast/crypto/hash_test.indirectCall1[...]",
					},
				),
			},
		},
		&event)
}

func TestRegisterInstrumentedSinks(t *testing.T) {
	var before [len(telemetry.InstrumentedSink)]uint64
	for i := range telemetry.InstrumentedSink {
		before[i] = telemetry.InstrumentedSink[i].Load()
	}
	t.Cleanup(func() {
		for i, count := range before {
			telemetry.InstrumentedSink[i].Store(count)
		}
	})

	hash.RegisterInstrumentedSinks(2)
	hash.RegisterInstrumentedSinks(3)

	assert.Equal(t,
		before[constants.VulnerabilityTypeWeakHash]+5,
		telemetry.InstrumentedSink[constants.VulnerabilityTypeWeakHash].Load())
	for i := range telemetry.InstrumentedSink {
		if constants.VulnerabilityType(i) != constants.VulnerabilityTypeWeakHash {
			assert.Equal(t, before[i], telemetry.InstrumentedSink[i].Load(), "unexpected change for %s", constants.VulnerabilityType(i))
		}
	}
}

func TestReportWeakHashDisabled(t *testing.T) {
	original := config.Enabled
	config.Enabled = false
	t.Cleanup(func() { config.Enabled = original })

	mockTracer := mocktracer.Start()
	t.Cleanup(mockTracer.Stop)
	before := telemetry.ExecutedSink.WeakHash.Load()

	// The disabled sink makes no report and no allocation, for every hash.
	allocations := testing.AllocsPerRun(10, func() {
		for _, algorithm := range []crypto.Hash{crypto.MD4, crypto.MD5, crypto.SHA1} {
			hash.ReportWeakHash(context.Background(), algorithm)
		}
	})

	assert.Zero(t, allocations)
	assert.Empty(t, mockTracer.FinishedSpans())
	assert.Equal(t, before, telemetry.ExecutedSink.WeakHash.Load())
}

func TestSHA1(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("the build is not instrumented, use `go tool orchestrion go test` or `scripts/otelc-test.sh` to run this test suite")
	}
	mockTracer := mocktracer.Start()
	t.Cleanup(mockTracer.Stop)

	assert.Equal(t,
		[sha1.Size]byte{0xaa, 0xf4, 0xc6, 0x1d, 0xdc, 0xc5, 0xe8, 0xa2, 0xda, 0xbe, 0xde, 0xf, 0x3b, 0x48, 0x2c, 0xd9, 0xae, 0xa9, 0x43, 0x4d},
		indirectCall1(sha1.Sum, []byte("hello")))

	spanList := mockTracer.FinishedSpans()
	require.Len(t, spanList, 1)
	assert.InDelta(t, 1.0, spanList[0].Tag(spans.SpanTagEnabled), 0)
	var event model.Event
	require.NoError(t, json.Unmarshal([]byte(spanList[0].Tag(spans.SpanTagJson).(string)), &event))
	require.Equal(t, "vulnerability", spanList[0].OperationName())
	require.Equal(t, "vulnerability", spanList[0].Tag(ext.SpanType))

	require.Len(t, event.Vulnerabilities, 1)
	require.NotNil(t, event.Vulnerabilities[0].Location)
	path := event.Vulnerabilities[0].Location.Path
	require.Truef(t, linedirective.PathMatches(path, fixturePath), "path %q", path)

	assert.Equal(t,
		&model.Event{
			Vulnerabilities: []model.Vulnerability{
				model.NewVulnerability(
					constants.VulnerabilityTypeWeakHash,
					model.NewEvidenceString("SHA-1"),
					&model.Location{
						SpanID:  spanList[0].Context().SpanID(),
						StackID: spanList[0].Tag("_dd.stack").(map[string][]*instrumentation.StackTrace)["vulnerability"][0].ID,
						Path:    path,
						Line:    1337,
						Method:  "github.com/DataDog/dd-iast-go/iast/crypto/hash_test.indirectCall1[...]",
					},
				),
			},
		},
		&event)
}

func TestHash(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("the build is not instrumented, use `go tool orchestrion go test` or `scripts/otelc-test.sh` to run this test suite")
	}

	// For this test we specifically don't want deduplication to happen.
	originalDeduplicationEnabled := config.DeduplicationEnabled
	config.DeduplicationEnabled = false
	t.Cleanup(func() {
		config.DeduplicationEnabled = originalDeduplicationEnabled
	})

	mockTracer := mocktracer.Start()
	t.Cleanup(mockTracer.Stop)

	type expected struct {
		Digest []byte
	}
	cases := map[crypto.Hash]expected{
		crypto.MD4: {
			Digest: []byte{0x86, 0x64, 0x37, 0xcb, 0x7a, 0x79, 0x4b, 0xce, 0x2b, 0x72, 0x7a, 0xcc, 0x03, 0x62, 0xee, 0x27},
		},
		crypto.MD5: {
			Digest: []byte{0x5d, 0x41, 0x40, 0x2a, 0xbc, 0x4b, 0x2a, 0x76, 0xb9, 0x71, 0x9d, 0x91, 0x10, 0x17, 0xc5, 0x92},
		},
		crypto.SHA1: {
			Digest: []byte{0xaa, 0xf4, 0xc6, 0x1d, 0xdc, 0xc5, 0xe8, 0xa2, 0xda, 0xbe, 0xde, 0x0f, 0x3b, 0x48, 0x2c, 0xd9, 0xae, 0xa9, 0x43, 0x4d},
		},
	}

	originalVulnerabilitiesPerRequest := config.VulnerabilitiesPerRequest
	config.VulnerabilitiesPerRequest = len(cases)
	t.Cleanup(func() {
		config.VulnerabilitiesPerRequest = originalVulnerabilitiesPerRequest
	})

	expectedEvidence := make([]string, 0, len(cases))

	// Create the span explicitly (not with a "//dd:span" directive): the
	// directive is an Orchestrion feature, and this test must also run with otelc.
	func() {
		span, _ := tracer.StartSpanFromContext(context.Background(), "test")
		defer span.Finish()

		for alg, exp := range cases {
			h := indirectCall0(alg.New)
			n, err := h.Write([]byte("hello"))
			require.NoError(t, err)
			require.Equal(t, 5, n)
			act := h.Sum(nil)
			assert.Equal(t, exp.Digest, act, "hash algorithm %s", alg)

			expectedEvidence = append(expectedEvidence, alg.String())
		}
	}()

	spanList := mockTracer.FinishedSpans()

	require.Len(t, spanList, 1)
	assert.InDelta(t, 1.0, spanList[0].Tag(spans.SpanTagEnabled), 0)
	assert.Equal(t, "test", spanList[0].OperationName())
	var event model.Event
	require.NoError(t, json.Unmarshal([]byte(spanList[0].Tag(spans.SpanTagJson).(string)), &event))
	require.Len(t, event.Vulnerabilities, len(cases))

	expectedVulns := make([]model.Vulnerability, 0, len(cases))
	for i, evidence := range expectedEvidence {
		require.NotNil(t, event.Vulnerabilities[i].Location)
		path := event.Vulnerabilities[i].Location.Path
		require.Truef(t, linedirective.PathMatches(path, fixturePath), "path %q", path)
		expectedId := spanList[0].Tag("_dd.stack").(map[string][]*instrumentation.StackTrace)["vulnerability"][i].ID
		expectedVulns = append(expectedVulns, model.NewVulnerability(
			constants.VulnerabilityTypeWeakHash,
			model.NewEvidenceString(evidence),
			&model.Location{
				SpanID:  spanList[0].Context().SpanID(),
				StackID: expectedId,
				Path:    path,
				Line:    1337,
				Method:  "github.com/DataDog/dd-iast-go/iast/crypto/hash_test.indirectCall0[...]",
			},
		))
	}

	assert.Equal(t,
		expectedVulns,
		event.Vulnerabilities,
	)
}

// indirectCall1 calls the provided function and returns its result. This must
// remain last in the file, as it includes a line directive to ensure the call
// site is stable and independent from the actual filesystem location of the
// source under test.
func indirectCall0[T any](fn func() T) T {
	return /*line /path/to/file.go:1337*/ fn()
}

// indirectCall1 calls the provided function and returns its result. This must
// remain last in the file, as it includes a line directive to ensure the call
// site is stable and independent from the actual filesystem location of the
// source under test.
func indirectCall1[A any, T any](fn func(A) T, arg A) T {
	return /*line /path/to/file.go:1337*/ fn(arg)
}
