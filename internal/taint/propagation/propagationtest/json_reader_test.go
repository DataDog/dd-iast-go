// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package propagationtest

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

// betweenReader gives the destination of each read to another reader, as a reader of the application that
// adds no buffer does. change, when it is not nil, runs on the bytes of each read before the read returns.
type betweenReader struct {
	inner  io.Reader
	change func(written []byte)
}

func (r *betweenReader) Read(p []byte) (int, error) {
	n, err := r.inner.Read(p)
	if r.change != nil {
		r.change(p[:n])
	}
	return n, err
}

// TestJSONDecoderArrayAndItsReader checks which labels a decoder trusts when it reads again into the array that
// it has. Only the reader of the decoder itself can label that read as memory that only instrumented code
// writes: a reader between the decoder and the source can change the bytes after the source labelled them.
func TestJSONDecoderArrayAndItsReader(t *testing.T) {
	requireJSONBuild(t)
	bothTrustRules(t, func(c *readerCase) {
		requireJSONHooks(t)
		const first, second, changed = "first-value-of-the-request", "second-value-of-the-request", "bytes-that-no-request-sent!"
		one := `{"name":"` + second + `"}`
		// The second document starts at the end of the first one: the decoder has no unread byte when it reads
		// again, and keeps its array.
		two := `{"name":"` + first + `"}` + one
		decodeSecond := func(t *testing.T, reader io.Reader, want string) string {
			t.Helper()
			decoder := json.NewDecoder(reader)
			var value jsonDocument
			for range 2 {
				if err := decoder.Decode(&value); err != nil {
					t.Fatal(err)
				}
			}
			if value.Name != want {
				t.Fatalf("%s: second document %q, want %q", c.name, value.Name, want)
			}
			return value.Name
		}
		source := func() *bodyReader {
			return &bodyReader{data: []byte(two), label: c.b, size: len(two) - len(one)}
		}

		c.run("the source is the reader of the decoder", func(t *testing.T) {
			body := source()
			value := decodeSecond(t, body, second)
			// The read of each document, and each later read that finds the end of the data.
			if body.private < 2 {
				t.Errorf("%s: %d reads had the private kind, want 2 or more", c.name, body.private)
			}
			if mask := c.mask(value); mask != repeat("B", len(value)) {
				t.Errorf("%s: mask %s", c.name, mask)
			}
		})

		c.run("a reader between the decoder and the source", func(t *testing.T) {
			body := source()
			value := decodeSecond(t, &betweenReader{inner: body}, second)
			if body.private != 0 {
				t.Errorf("%s: %d reads had the private kind, want 0", c.name, body.private)
			}
			// The labels are those of memory that the application can write: only the rule with the copies
			// trusts them.
			want := repeat("B", len(value))
			if c.observedOnly {
				want = repeat(".", len(value))
			}
			if mask := c.mask(value); mask != want {
				t.Errorf("%s: mask %s, want %s", c.name, mask, want)
			}
		})

		c.run("a reader that changes the bytes of the source", func(t *testing.T) {
			if len(changed) != len(second) {
				t.Fatal("the replacement must have the length of the value")
			}
			reader := &betweenReader{inner: source(), change: func(written []byte) {
				if at := bytes.Index(written, []byte(second)); at >= 0 {
					copy(written[at:], changed)
				}
			}}
			value := decodeSecond(t, reader, changed)
			if mask := c.mask(value); strings.Trim(mask, ".") != "" {
				t.Errorf("%s: the bytes that the reader wrote have the mask %s", c.name, mask)
			}
		})
	})
}
