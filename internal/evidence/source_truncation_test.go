// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package evidence

import (
	"testing"

	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/stretchr/testify/require"
)

func TestSourceKeepsEarlierTruncation(t *testing.T) {
	testSettings(t)
	for _, name := range []string{"input", "Authorization"} {
		t.Run(name, func(t *testing.T) {
			_, sources, ok := BuildSQL(SQL{Query: "SELECT value", Parts: []Part{{Start: 7, End: 12, Source: 0}}, Sources: []Source{{Name: name, Value: "value", Truncated: model.TruncatedSideRight}}})
			require.True(t, ok)
			require.Len(t, sources, 1)
			require.Equal(t, model.TruncatedSideRight, sources[0].Truncated)
		})
	}
}
