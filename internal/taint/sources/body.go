// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sources

import (
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/taint/owner"
)

// BodyRead labels the n bytes that the Read of the request body b wrote in p.
func BodyRead(b any, p []byte, n int) {
	if n <= 0 || n > len(p) {
		return
	}
	// The second word of an interface value is its data pointer: the hooks give pointer receivers only.
	receiver := (*[2]unsafe.Pointer)(unsafe.Pointer(&b))[1]                    //nolint:gosec // See above.
	owner.LabelBody(receiver, unsafe.Pointer(unsafe.SliceData(p)), uintptr(n)) //nolint:gosec // The slice stays live through the call.
}
