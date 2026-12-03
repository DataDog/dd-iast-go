// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package model

import (
	"testing"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/stretchr/testify/require"
)

func TestAddTaintedVulnerabilityMapsSources(t *testing.T) {
	quota, dedup := config.VulnerabilitiesPerRequest, config.DeduplicationEnabled
	t.Cleanup(func() { config.VulnerabilitiesPerRequest, config.DeduplicationEnabled = quota, dedup })
	config.VulnerabilitiesPerRequest, config.DeduplicationEnabled = 3, true
	sourceA := NewSourceString(constants.OriginHttpRequestParameter, "a", "alpha")
	sourceB := NewSourceString(constants.OriginHttpRequestHeader, "b", "bravo")
	event := NewEvent()
	first := Vulnerability{Hash: 1, Type: constants.VulnerabilityTypeSqlInjection, Evidence: NewEvidenceTaintedValue([]ValuePart{NewValuePartTaintedString("alpha", 0, nil), NewValuePartTaintedString("bravo", 1, nil)})}
	require.True(t, event.AddTaintedVulnerability(first, []Source{sourceA, sourceB}))
	second := Vulnerability{Hash: 2, Type: constants.VulnerabilityTypeSqlInjection, Evidence: NewEvidenceTaintedValue([]ValuePart{NewValuePartTaintedString("bravo", 0, nil), NewValuePartTaintedString("alpha", 1, nil)})}
	require.True(t, event.AddTaintedVulnerability(second, []Source{sourceB, sourceA}))
	require.Len(t, event.Sources, 2)
	require.Equal(t, 1, *event.Vulnerabilities[1].Evidence.ValueParts[0].SourceIndex)
	require.Equal(t, 0, *event.Vulnerabilities[1].Evidence.ValueParts[1].SourceIndex)
	require.Equal(t, 0, *second.Evidence.ValueParts[0].SourceIndex)
	require.False(t, event.AddTaintedVulnerability(second, []Source{sourceB, sourceA}))
	invalid := Vulnerability{Hash: 3, Type: constants.VulnerabilityTypeSqlInjection, Evidence: NewEvidenceTaintedValue([]ValuePart{NewValuePartTaintedString("bad", 4, nil)})}
	require.False(t, event.AddTaintedVulnerability(invalid, []Source{sourceA}))
	require.Len(t, event.Sources, 2)
	require.Len(t, event.Vulnerabilities, 2)
}
