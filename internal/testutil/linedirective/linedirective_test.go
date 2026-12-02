// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package linedirective

import "testing"

func TestPathMatches(t *testing.T) {
	const fixture = "/path/to/file.go"
	tests := []struct {
		name  string
		goos  string
		got   string
		want  string
		match bool
	}{
		{"linux exact", "linux", fixture, fixture, true},
		{"darwin exact", "darwin", fixture, fixture, true},
		{"linux prefix", "linux", "/home/u/repo/path/to/file.go", fixture, false},
		{"darwin prefix", "darwin", "/home/u/repo/path/to/file.go", fixture, false},
		{"windows exact", "windows", fixture, fixture, true},
		{"windows slash", "windows", "D:/a/dd-iast-go/dd-iast-go/iast/crypto/cipher/path/to/file.go", fixture, true},
		{"windows backslash", "windows", `D:\a\repo\iast\crypto\hash\path\to\file.go`, fixture, true},
		{"windows trimpath", "windows", "github.com/DataDog/dd-iast-go/iast/crypto/hash/path/to/file.go", fixture, true},
		{"windows boundary", "windows", "D:/a/repo/xpath/to/file.go", fixture, false},
		{"windows extension", "windows", "D:/a/repo/path/to/file.go.bak", fixture, false},
		{"windows filename", "windows", "D:/a/repo/path/to/other.go", fixture, false},
		{"windows relative", "windows", "path/to/file.go", fixture, false},
		{"windows empty", "windows", "", fixture, false},
		{"invalid fixture", "windows", "D:/a/path/to/file.go", "path/to/file.go", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := pathMatches(tt.goos, tt.got, tt.want); got != tt.match {
				t.Errorf("pathMatches(%q, %q, %q) = %t, want %t", tt.goos, tt.got, tt.want, got, tt.match)
			}
		})
	}
}
