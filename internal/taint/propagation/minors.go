// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagation

import (
	"runtime"
	"strings"
)

// supportedMinors lists the Go minors that have drift goldens for the internals that the wrappers rely on.
var supportedMinors = [...]string{"go1.26", "go1.27"}

var runtimeVersion = runtime.Version

// goVersion is a variable for tests.
var goVersion = runtimeVersion

// jsonV2Minors lists the Go minors that have drift goldens for the second implementation of encoding/json.
var jsonV2Minors = [...]string{"go1.27"}

// supportedMinor reports whether the wrappers that rely on standard library internals can run on this toolchain.
func supportedMinor() bool { return minorIn(supportedMinors[:]) }

// minorIn reports whether this toolchain is a release of one of the Go minors.
func minorIn(minors []string) bool {
	version := goVersion()
	for _, minor := range minors {
		rest, found := strings.CutPrefix(version, minor)
		if found && (rest == "" || rest[0] < '0' || rest[0] > '9') {
			return true
		}
	}
	return false
}
