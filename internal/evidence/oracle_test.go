// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package evidence_test

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/DataDog/dd-iast-go/internal/evidence"
	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

type generatedQuery struct {
	text     string
	markers  []string
	keywords []string
	parts    []evidence.Part
	sources  []evidence.Source
	portable bool
}

func generateQuery(input []byte) generatedQuery {
	var b strings.Builder
	b.WriteString("SELECT col")
	result := generatedQuery{
		portable: true,
		keywords: []string{"SELECT"},
		parts:    []evidence.Part{{Start: 7, End: 10, Source: 0}},
		sources:  []evidence.Source{{Origin: constants.OriginHttpRequestParameter, Name: "field", Value: "col"}},
	}
	for i, v := range input {
		if i >= 32 {
			break
		}
		hash := sha256.Sum256(append(append([]byte(nil), input...), byte(i)))
		var letters [12]byte
		for j := range letters {
			letters[j] = 'A' + hash[j]%26
		}
		letter := string(letters[:])
		number := fmt.Sprintf("%012d", uint64(100000000000)+uint64(hash[0])*1000000+uint64(hash[1])*100+uint64(i))
		var fragment, marker string
		kind := v % 27
		switch kind {
		case 0:
			fragment, marker = "'"+letter+"'", letter
		case 1:
			fragment, marker = "\""+letter+"\"", letter
			result.portable = false
		case 2:
			fragment, marker = "/*"+letter+"*/", letter
		case 3:
			fragment, marker = "--"+letter+"\n", letter
		case 4:
			fragment, marker = "#"+letter+"\n", letter
			result.portable = false
		case 5:
			fragment, marker = number, number
		case 6:
			fragment = fmt.Sprintf("0x%012x", uint64(0xab0000000000)+uint64(hash[0])*1000+uint64(i))
			marker = fragment[2:]
			result.portable = false
		case 7:
			fragment, marker = "$tag$"+letter+"$tag$", letter
			result.portable = false
		case 8:
			fragment, marker = "q'[x'"+letter+"'x]'", letter
			result.portable = false
		case 9:
			fragment = "col"
		case 10:
			fragment = "/"
			result.portable = false
		case 11:
			fragment = "="
			result.portable = false
		case 12:
			fragment = "\x00"
			result.portable = false
		case 13:
			fragment, marker = "/*outer/*"+letter+"*/end*/", letter
			result.portable = false
		case 14:
			fragment, marker = "$func$"+letter+"$func$", letter
			result.portable = false
		case 15:
			fragment, marker = "NQ'{"+letter+"}'", letter
			result.portable = false
		case 16:
			fragment, marker = "'x\\'"+letter+"'", letter
			result.portable = false
		case 17:
			fragment = "+"
			result.portable = false
		case 18:
			fragment = "-"
			result.portable = false
		case 19:
			fragment = "*"
			result.portable = false
		case 20:
			fragment = ","
			result.portable = false
		case 21:
			fragment = "("
			result.portable = false
		case 22:
			fragment = ")"
			result.portable = false
		case 23:
			fragment = "FROM"
			result.keywords = append(result.keywords, fragment)
		case 24:
			fragment, marker = "Q'[x'"+letter+"'x]'", letter
			result.portable = false
		case 25:
			fragment, marker = "nq'[x'"+letter+"'x]'", letter
			result.portable = false
		case 26:
			fragment, marker = "nQ'[x'"+letter+"'x]'", letter
			result.portable = false
		}
		last := b.String()[b.Len()-1]
		numberOrQuote := kind == 5 || kind == 6 || kind == 8 || kind == 15 || kind >= 24
		identEnd := last >= 'a' && last <= 'z' || last >= 'A' && last <= 'Z' || last >= '0' && last <= '9' || last == '_' || last == '$' || last >= 0x80
		space := v&32 != 0 || numberOrQuote && identEnd
		if space {
			b.WriteByte(' ')
		} else {
			result.portable = false
		}
		start := b.Len()
		b.WriteString(fragment)
		if v&64 != 0 && kind != 23 && len(fragment) > 0 {
			result.parts = append(result.parts, evidence.Part{Start: start, End: b.Len(), Source: 0})
		}
		if marker != "" {
			result.markers = append(result.markers, marker)
		}
	}
	result.text = b.String()
	return result
}
