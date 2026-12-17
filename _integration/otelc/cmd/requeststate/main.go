// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Command requeststate prints what an application sees in its requests. The tests build it with no
// instrumentation tool, and compare its output with the output of the same code in a woven build.
package main

import (
	"fmt"
	"os"

	"github.com/DataDog/dd-iast-go/_integration/otelc/internal/requeststate"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: requeststate <scenario>")
		os.Exit(2)
	}
	if err := requeststate.Run(os.Args[1], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "requeststate:", err)
		os.Exit(1)
	}
}
