// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package command

import (
	"flag"
	"testing"

	"github.com/DataDog/dd-iast-go/internal/testutil/sinktest"
)

var updateSinkGolden = flag.Bool("update-sink-golden", false, "update sink drift goldens")

func TestSinkDrift(t *testing.T) {
	sinktest.Drift(t, *updateSinkGolden, "os/exec/exec.go", "*Cmd.Start", "*Cmd.Run", "*Cmd.Output", "*Cmd.CombinedOutput", "Command", "CommandContext")
}
