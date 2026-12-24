// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package stdlib holds the rules that keep taint ranges through standard library functions that copy bytes with
// no runtime hook, and the rule that gives their origin to the values of a multipart form.
//
// # Bypass tokens
//
// Each hook of orchestrion.yml and otelc.yml gives a token to its hook target. The target puts the token on the
// goroutine before it calls the original function, so that the hook lets that call through. A token belongs to
// 1 hook: 2 hooks with the same token can let a call of the other one through. Each hooked package has a range
// of 10 tokens, and a new hook takes the next free token of the range of its package. The other tokens
// below 50 belong to the rules of other packages of this module (the request sources and the sinks).
//
//	Tokens      Package     In use
//	33, 34      io          33 (ReadAll); 34 is the token of its self-test
//	50 to 59    fmt         50 to 54
//	60 to 69    strings     60 to 67
//	70 to 79    bytes       70 to 78
//	80 to 89    strconv     80 to 84
//	90 to 99    net/url     90 to 91
//	100 to 109  bufio       100 to 102
//	110 to 119  io readers  110 to 113 (the readers of bytes and of strings)
//	130 to 139  encoding/json  130 to 133 (the first implementation), 134 to 137 (the second one); 120 to 129
//	                           belong to the SQL sanitizers
//	140 to 149  mime/multipart  140
package stdlib

import (
	_ "github.com/DataDog/dd-iast-go/internal/taint/propagation" // The hooks call into this package.
	_ "github.com/DataDog/dd-iast-go/internal/taint/sources"     // The hook of mime/multipart calls into this package.
)
