// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package evidence builds tainted vulnerability evidence.
package evidence

import (
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

// Foreign identifies a part whose source is not owned by the request.
const Foreign = -1

type Source struct {
	Origin      constants.Origin
	Name, Value string
	Sensitive   bool
	Truncated   model.TruncatedSide
}

type Part struct {
	Start, End  int
	Source      int
	Sensitive   bool
	SecureMarks []constants.VulnerabilityType
}

type SQL struct {
	Query   string
	Parts   []Part
	Sources []Source
}

type Word struct {
	Text  string
	Parts []Part
	// Redact masks the full word when redaction is enabled, also where the
	// redaction of command arguments keeps a word (the command name, and the
	// word after "sudo" or "doas"). It has no effect when redaction is disabled.
	Redact bool
}

type Command struct {
	Words   []Word
	Sources []Source
}
