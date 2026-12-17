// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package owner

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/config"
	"github.com/DataDog/dd-iast-go/internal/model"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
	"github.com/DataDog/dd-iast-go/internal/taint/heapranges"
)

func TestAttributionCachesSourceCopies(t *testing.T) {
	maxRanges, maxValue := config.MaxRangeCount, config.TruncationMaxValue
	t.Cleanup(func() { config.MaxRangeCount, config.TruncationMaxValue = maxRanges, maxValue })
	config.MaxRangeCount, config.TruncationMaxValue = 10, 16384
	backend := fake()
	table := newTable(1, backend.backend())
	request := table.start(1)
	defer table.finish(1)
	data := []byte("value")
	p := unsafe.Pointer(&data[0]) //nolint:gosec // The test keeps data live through the call.
	value := strings.Repeat("x", 8192)
	if !table.addSource(request, p, uintptr(len(data)), heapranges.Immutable, constants.OriginHttpRequestPath, "first", value) ||
		!table.addSource(request, p, uintptr(len(data)), heapranges.Immutable, constants.OriginHttpRequestPath, "second", "other") {
		t.Fatal("source refused")
	}
	cache := make(map[heapranges.Origin]model.Source)
	backend.rangeData = []heapranges.Range{{Off: 0, Len: 5, Origin: heapranges.Origin(request)}}
	first := table.attributeCached(request, p, 5, nil, cache)
	backend.rangeData[0].Origin |= 1 << 54
	second := table.attributeCached(request, p, 5, nil, cache)
	if len(first) != 1 || len(second) != 1 || !first[0].Known || !second[0].Known || len(cache) != 1 ||
		unsafe.StringData(first[0].Source.Name) != unsafe.StringData(second[0].Source.Name) || //nolint:gosec // The test compares live strings.
		unsafe.StringData(first[0].Source.Value) != unsafe.StringData(second[0].Source.Value) { //nolint:gosec // The test compares live strings.
		t.Fatal("repeated source was copied again")
	}
	backend.rangeData[0].Origin = heapranges.Origin(request) | (1 << 46)
	third := table.attributeCached(request, p, 5, nil, cache)
	if len(third) != 1 || !third[0].Known || third[0].Source.Name != "second" || len(cache) != 2 {
		t.Fatalf("distinct source = %+v", third)
	}
}
