// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"io"
	"net/http"
	"unsafe"
	"weak"

	"github.com/DataDog/dd-iast-go/internal/instrumentation/telemetry"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

const (
	maxHeaderValues = 64
	// A longer header value gets no label: a label on a part of it would show the rest as clean text.
	maxHeaderValue = 8 << 10
	maxSourceValue = 64 << 10
)

// labelRequest labels the request data in place and registers the request body. It writes to no field, map or
// slice of the request. The order matters: the path and the query can share the memory of the request URI, and
// the last label wins.
func (t *table) labelRequest(owner heapranges.Owner, r *http.Request) {
	// The executed source metric gets 1 for each origin that has a value, not 1 for each label: these values
	// have no accessor, and the count must not depend on the limits of the labels.
	if r.RequestURI != "" {
		telemetry.ExecutedSource.Add(constants.OriginHttpRequestUri)
	}
	t.labelValue(owner, r.RequestURI, constants.OriginHttpRequestUri)
	if r.URL != nil {
		if r.URL.Path != "" || r.URL.RawPath != "" {
			telemetry.ExecutedSource.Add(constants.OriginHttpRequestPath)
		}
		if r.URL.RawQuery != "" {
			telemetry.ExecutedSource.Add(constants.OriginHttpRequestQuery)
		}
		t.labelValue(owner, r.URL.Path, constants.OriginHttpRequestPath)
		t.labelValue(owner, r.URL.RawPath, constants.OriginHttpRequestPath)
		t.labelValue(owner, r.URL.RawQuery, constants.OriginHttpRequestQuery)
	}
	labelled, counted := 0, false
headers:
	for key, values := range r.Header {
		for _, value := range values {
			if !counted && value != "" {
				counted = true
				telemetry.ExecutedSource.Add(constants.OriginHttpRequestHeader)
			}
			if labelled == maxHeaderValues {
				break headers
			}
			if len(value) < 2 || len(value) > maxHeaderValue {
				continue
			}
			labelled++
			t.addSource(owner, unsafe.Pointer(unsafe.StringData(value)), uintptr(len(value)), heapranges.Immutable, constants.OriginHttpRequestHeader, key, value) //nolint:gosec // The string stays live through the call.
		}
	}
	t.registerBody(owner, r.Body)
}

func (t *table) labelValue(owner heapranges.Owner, value string, origin constants.Origin) {
	if len(value) < 2 || len(value) > maxSourceValue {
		return
	}
	t.addSource(owner, unsafe.Pointer(unsafe.StringData(value)), uintptr(len(value)), heapranges.Immutable, origin, "", value) //nolint:gosec // The string stays live through the call.
}

func (t *table) registerBody(owner heapranges.Owner, body io.ReadCloser) {
	receiver := bodyReceiver(body)
	if receiver == nil {
		return
	}
	s := t.pin(owner)
	if s == nil {
		return
	}
	defer t.unpin(owner)
	if !s.mu.TryLock() {
		telemetry.TaintDropped[telemetry.OwnerBusy].Add(1)
		return
	}
	defer s.mu.Unlock() // +checklocksignore — TryLock is not modeled by checklocks.

	s.registerBodyLocked(receiver) // +checklocksforce
}

// +checklocks:s.mu
func (s *slot) registerBodyLocked(receiver unsafe.Pointer) {
	s.bodyWeak = weak.Make((*byte)(receiver))
	s.bodyAddr.Store(uintptr(receiver))
}
