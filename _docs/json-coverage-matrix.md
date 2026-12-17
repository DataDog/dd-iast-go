<!-- Code generated from _integration/otelc/testdata/json-coverage-matrix.golden. DO NOT EDIT. -->
<!-- To make this file again: go -C _integration/otelc generate ./internal/jsonmatrix -->

# JSON coverage matrix

This baseline measures the taint tracking of a JSON request body with only the runtime hooks, the request body
source, the `io.ReadAll` wrapper, and the wrappers of `bufio.Reader`, `bytes.Reader` and `strings.Reader`: no wrapper
exists yet for `encoding/json`, and each scenario builds its SQL query with plain concatenation.

Each handler decodes the body into a struct, and sends one string field to `database/sql`. Each cell is
measured with 3 documents: a small one (less than 64 bytes), and 2 documents of about 6 KiB, with the field at
the start and at the end.

- **detected**: for each of the 3 documents, the report has the SQL injection finding, and its only tainted part
  is the decoded value, with the body of the same request as its source.
- **safe miss**: for 1 document or more, the report has no finding, or its finding has only a part of the value.

A finding on a value that is not tainted, or a report with data of another request, is not a possible result:
the test `TestJSONCoverageMatrix` fails.

## Go 1.26 with `encoding/json` v1

| Decoding pattern | `net/http` `ServeMux` with the dd-trace-go integration | chi router with only the chi middleware | `render.DecodeJSON` of `github.com/go-chi/render` |
|---|---|---|---|
| `json.NewDecoder(r.Body).Decode` | safe miss (1) | safe miss (1) | safe miss (2) |
| `io.ReadAll` + `json.Unmarshal` | detected (3) | detected (3) | safe miss (4) |
| `http.MaxBytesReader` | safe miss (5) | safe miss (5) | safe miss (5) |
| `bufio.NewReader` | safe miss (6) | safe miss (6) | safe miss (6) |
| `io.TeeReader` | safe miss (7) | safe miss (7) | safe miss (7) |
| `io.MultiReader` | safe miss (8) | safe miss (8) | safe miss (8) |
| `gzip.NewReader` | safe miss (9) | safe miss (9) | safe miss (9) |
| One decoder for several documents | safe miss (10) | safe miss (10) | safe miss (11) |

## Go 1.27 with `encoding/json` v2

| Decoding pattern | `net/http` `ServeMux` with the dd-trace-go integration | chi router with only the chi middleware | `render.DecodeJSON` of `github.com/go-chi/render` |
|---|---|---|---|
| `json.NewDecoder(r.Body).Decode` | safe miss (12) | safe miss (12) | safe miss (13) |
| `io.ReadAll` + `json.Unmarshal` | detected (3) | detected (3) | safe miss (14) |
| `http.MaxBytesReader` | safe miss (15) | safe miss (15) | safe miss (15) |
| `bufio.NewReader` | safe miss (16) | safe miss (16) | safe miss (16) |
| `io.TeeReader` | safe miss (17) | safe miss (17) | safe miss (17) |
| `io.MultiReader` | safe miss (18) | safe miss (18) | safe miss (18) |
| `gzip.NewReader` | safe miss (9) | safe miss (9) | safe miss (9) |
| One decoder for several documents | safe miss (19) | safe miss (19) | safe miss (11) |

## Go 1.27 with `encoding/json` v1

| Decoding pattern | `net/http` `ServeMux` with the dd-trace-go integration | chi router with only the chi middleware | `render.DecodeJSON` of `github.com/go-chi/render` |
|---|---|---|---|
| `json.NewDecoder(r.Body).Decode` | safe miss (1) | safe miss (1) | safe miss (2) |
| `io.ReadAll` + `json.Unmarshal` | detected (3) | detected (3) | safe miss (4) |
| `http.MaxBytesReader` | safe miss (5) | safe miss (5) | safe miss (5) |
| `bufio.NewReader` | safe miss (6) | safe miss (6) | safe miss (6) |
| `io.TeeReader` | safe miss (7) | safe miss (7) | safe miss (7) |
| `io.MultiReader` | safe miss (8) | safe miss (8) | safe miss (8) |
| `gzip.NewReader` | safe miss (9) | safe miss (9) | safe miss (9) |
| One decoder for several documents | safe miss (10) | safe miss (10) | safe miss (11) |

## Reasons

The number in a cell is the number of its reason.

1. The decoder reads the body in steps: a document larger than the first buffer of the decoder (512 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
2. `render.DecodeJSON` uses `json.NewDecoder`: a document larger than the first buffer of the decoder (512 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
3. The `io.ReadAll` wrapper keeps the labels of each read, and `json.Unmarshal` makes each string directly from the bytes of the result.
4. `render.DecodeJSON` needs a reader: the `bytes.Reader` wrapper keeps the labels of the result of `io.ReadAll` in the buffer of the decoder, so the limit is the one of the decoder: a document larger than the first buffer of the decoder (512 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
5. `http.MaxBytesReader` lets the body write into the buffer of the decoder, so the limit is the one of the decoder: a document larger than the first buffer of the decoder (512 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
6. The `bufio.Reader` wrapper keeps the labels of the bytes that the decoder reads from its buffer, so the limit is the one of the decoder: a document larger than the first buffer of the decoder (512 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
7. `io.TeeReader` lets the body write into the buffer of the decoder, so the limit is the one of the decoder: a document larger than the first buffer of the decoder (512 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
8. `io.MultiReader` lets the body write into the buffer of the decoder, so the limit is the one of the decoder: a document larger than the first buffer of the decoder (512 bytes, or 1.5 KiB after the first byte) is moved to a larger buffer by a copy with no hook, and loses its labels.
9. The labels are on the compressed bytes of the body: `gzip.Reader` writes the document into new memory, which has no label.
10. The second document is in the buffer of the decoder, after the first one, so the limit is the one of the decoder: a document larger than the first buffer of the decoder (512 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
11. `render.DecodeJSON` reads the body to its end when it decodes the first document: the second document does not reach the handler.
12. The decoder reads the body in steps: a document larger than the first buffer of the decoder (64 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
13. `render.DecodeJSON` uses `json.NewDecoder`: a document larger than the first buffer of the decoder (64 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
14. `render.DecodeJSON` needs a reader: the `bytes.Reader` wrapper keeps the labels of the result of `io.ReadAll` in the buffer of the decoder, so the limit is the one of the decoder: a document larger than the first buffer of the decoder (64 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
15. `http.MaxBytesReader` lets the body write into the buffer of the decoder, so the limit is the one of the decoder: a document larger than the first buffer of the decoder (64 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
16. The `bufio.Reader` wrapper keeps the labels of the bytes that the decoder reads from its buffer, so the limit is the one of the decoder: a document larger than the first buffer of the decoder (64 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
17. `io.TeeReader` lets the body write into the buffer of the decoder, so the limit is the one of the decoder: a document larger than the first buffer of the decoder (64 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
18. `io.MultiReader` lets the body write into the buffer of the decoder, so the limit is the one of the decoder: a document larger than the first buffer of the decoder (64 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
19. The second document is in the buffer of the decoder, after the first one, so the limit is the one of the decoder: a document larger than the first buffer of the decoder (64 bytes) is moved to a larger buffer by a copy with no hook, and loses its labels.
