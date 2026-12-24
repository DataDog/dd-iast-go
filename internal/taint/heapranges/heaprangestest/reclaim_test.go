// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heaprangestest

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/DataDog/dd-iast-go/internal/build"
)

func TestRecordLifetimeUnderConcurrency(t *testing.T) {
	if !build.Instrumented() {
		t.Skip("requires a woven build")
	}
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("unsupported platform")
	}
	settings := buildSettings()
	if settings["-asan"] == "true" || settings["-msan"] == "true" {
		t.Skip("unsupported sanitizer")
	}
	program := initProgram(t)
	t.Setenv("GOMAXPROCS", "2")
	for _, scenario := range []string{"chain", "pinned", "batch", "snapshot", "snapshot-list", "snapshot-exhausted", "writer-reuse", "free-list-aba", "reader-paused", "reader-unannounced", "two-writers", "two-writers-poison", "writer-paused", "full-queue", "unpublished-cas", "unpublished-partial", "parallel-rounds", "concurrent", "concurrent-sweep", "timeout-hold", "timeout-batch", "timeout-pop"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			output, err := runInit(t, initCommand(ctx, program, "reclaim", scenario))
			if err != nil {
				t.Fatalf("init program: %v", err)
			}
			var got struct {
				Valid   bool `json:"reclaim_valid"`
				Timeout bool `json:"pause_timeout"`
			}
			if err := json.Unmarshal(output, &got); err != nil || !got.Valid || got.Timeout != strings.HasPrefix(scenario, "timeout-") {
				t.Fatalf("reclamation result %q: %v", output, err)
			}
		})
	}
}
