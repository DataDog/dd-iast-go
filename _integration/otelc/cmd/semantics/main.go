// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package main

import (
	"os"

	"github.com/DataDog/dd-iast-go/_integration/otelc/internal/semantics"
)

func main() { semantics.Run(os.Stdout, os.Stderr) }
