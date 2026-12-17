// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package nestedbuild

import "os/exec"

// ownGroup does nothing on Windows: the wait for the output of a stopped
// command has a bound (outputWait), so its child processes cannot hold a test.
func ownGroup(*exec.Cmd) {}

// killGroup stops the command.
func killGroup(cmd *exec.Cmd) { _ = cmd.Process.Kill() }
