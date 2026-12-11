// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package injection

import (
	"sync/atomic"

	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

// The startup probe of each sink hook has its own number, so that a hook
// cannot answer for another one. The goroutine token of hook n is 20 + n.
const (
	// SQLHooks is the count of SQL sink hooks. Their numbers are 0 to SQLHooks-1.
	SQLHooks = 9
	// CommandHook is the number of the command sink hook.
	CommandHook = 9
)

var probed atomic.Uint32

// ConsumeProbe reports whether the call of a sink hook is a startup probe.
func ConsumeProbe(hook uint8) bool {
	if hook > CommandHook || !heapranges.TakeGoroutineToken(20+hook) {
		return false
	}
	probed.Or(1 << hook)
	return true
}

// Probe runs call as the startup probe of a sink hook, and reports whether the
// hook answered.
func Probe(hook uint8, call func() error) bool {
	heapranges.SetGoroutineToken(20 + hook)
	err := call()
	heapranges.TakeGoroutineToken(20 + hook)
	return err == nil && probed.Load()&(1<<hook) != 0
}
