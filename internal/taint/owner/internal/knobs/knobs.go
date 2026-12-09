// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package knobs exposes test hooks for the owner registry.
package knobs

import "github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"

var (
	BeforeTableAllocation func()
	StartStep             func(int)
	SpanStartStep         func(*tracer.Span, int)
	BeforeCAS             func(string)
	SlotRead              func()
	AfterPin              func()
	BeforePin             func()
	HiddenWrapper         func() uint32
	NoSnapshot            func() bool
	BrokenBodyLayout      func() bool
	BodyLabelStep         func()
	// Usage returns the largest number of source records and of arena bytes that a request uses.
	Usage func() (records, arena int)
)
