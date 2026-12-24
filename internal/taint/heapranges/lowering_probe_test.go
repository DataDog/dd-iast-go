// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoweringProbeCallsEachLowering(t *testing.T) {
	output := filepath.Join(t.TempDir(), "heapranges.a")
	cmd := exec.Command("go", "build", "-gcflags=github.com/DataDog/dd-iast-go/internal/taint/heapranges=-S", "-o", output, ".") //nolint:gosec // This runs the Go tool on the local package.
	text, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("compile probe: %v: %s", err, text)
	}
	assembly := string(text)
	for function, target := range map[string]string{
		"loweringProbeConcat":      "concatstring2",
		"loweringProbeConcatBytes": "concatbyte2",
		"loweringProbeByteString":  "slicebytetostring",
		"loweringProbeStringBytes": "stringtoslicebyte",
		"loweringProbeStringRunes": "stringtoslicerune",
		"loweringProbeRuneString":  "slicerunetostring",
		"loweringProbeGrow":        "growslice",
		"loweringProbeGrowBuffer":  "growsliceBuf",
	} {
		start := strings.Index(assembly, "."+function+" STEXT")
		if start < 0 {
			t.Errorf("missing %s", function)
			continue
		}
		body := assembly[start:]
		header := strings.IndexByte(body, '\n')
		if header < 0 {
			t.Errorf("missing body for %s", function)
			continue
		}
		if end := strings.Index(body[header+1:], " STEXT"); end >= 0 {
			body = body[:header+1+end]
		}
		if !strings.Contains(body, "runtime."+target+"(SB)") {
			t.Errorf("%s does not call runtime.%s", function, target)
		}
	}
}
