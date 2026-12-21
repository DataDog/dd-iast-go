// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build !unix

package main

import "os"

// maxRSS is not known on this operating system.
func maxRSS(*os.ProcessState) int64 { return 0 }

// freeDiskBytes is not known on this operating system.
func freeDiskBytes(string) (int64, bool) { return 0, false }
