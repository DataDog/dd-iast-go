// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package heapranges

import "os/exec"

func testCommand(name string, args ...string) *exec.Cmd {
	return exec.Command(name, args...) //nolint:gosec // The test runs Go or its own binary with test arguments.
}
