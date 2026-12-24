// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package nethttp holds the rules that taint net/http request data: the request body reads and the accessors of
// query and form values, cookies and path wildcards.
package nethttp

import _ "github.com/DataDog/dd-iast-go/internal/taint/sources" // The hooks call into this package.
