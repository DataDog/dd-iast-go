# Plan: propagate taint through readers, JSON decoders and multipart forms

**Outcome.** A value that a handler decodes from a tainted request body keeps its taint and its source: through `bufio` and the reader types, through `encoding/json` (v1 and v2), and through a multipart form. A value with bytes of 2 requests is never tainted.

**Delivery.** 4 pull requests, one on top of the other. This plan covers the 4, with 1 section for each. The owner approves it once. The approval of this plan is also the approval of the list of supported JSON patterns (section 3).

| PR | Title | Content |
|---|---|---|
| 1 | `feat(iast): propagate taint through bufio and io readers` | `bufio.Reader`, `bytes.Reader`, `strings.Reader` |
| 2 | `feat(iast): propagate taint through encoding/json` | JSON v1 (Go 1.26, and Go 1.27 with `GOEXPERIMENT=nojsonv2`) |
| 3 | `feat(iast): propagate taint through encoding/json/v2` | JSON v2 (Go 1.27), and the final coverage matrix |
| 4 | `feat(iast): taint multipart form fields` | The multipart source, and the checks across all wrappers |

**Main risk.** `net/http` reads each connection through a `bufio.Reader`. The hooks of PR 1 are on that path for each request of the application, also when taint tracking is off (1 flag load for each `fill` and `Read`). A defect there can change the behavior of every request. So the original function always runs, the hooks change only ranges, and a table test compares the woven results with unwoven results.

**Contract.** `_docs/design/taint-tracking-v0.md`, sections 1.2.7, 1.3.5, 1.5.1 to 1.5.3, 1.6 and 4.3. This file is in the draft PR only for the review of the plan. It is deleted before the PR leaves draft.

> **Rule for the code.** Code, comments, test names, test data, golden files, generated files, CI job names, the hook manifest, commit messages and PR descriptions never contain a criterion identifier, a section number or a decision number. Write what the code does.

## 1. What exists, and what is new

Exists (do not write again):

- `heapranges.Copy`, `Map`, `Clear`, `Ranges`, `MayHaveTaint`, and `RangeLog` (`Record` before a write, `Apply` after it; it keeps the snapshot reference of each range).
- The wrapper pattern of `internal/taint/propagation` (`io.ReadAll`, `fmt`): a ready flag in the runtime, a bypass token, a slow path that is not inlined, a self-test at init, `layout.go`, `minors.go`, the scanners of `mapping.go`, 1 drift golden for each Go minor.
- The request body hook: it clears then labels the bytes that each body `Read` wrote. So a reader that passes its buffer to the body needs no hook.
- `TestJSONCoverageMatrix` with its golden file and `_docs/json-coverage-matrix.md`; the sentinel with its manifest; `TestLabelsOnSharedOrChangedStorage`; `TestTextWrapperEscapes` and `TestTextWrappersAllocateLikeUnwoven`.
- The origin `http.request.multipart.parameter` (a constant with no producer).

New: the reader wrappers (PR 1), the JSON v1 wrappers (PR 2), the JSON v2 wrappers and the goroutine token of `Decode` (PR 3), the multipart source and 4 tests across all wrappers (PR 4).

## 2. Decisions

Each decision has its reason. None is open.

1. **Location and form.** Go code in `internal/taint/propagation` (`bufio.go`, `readers.go`, `json.go`, `jsonv2.go`); rules in `instrumentation/stdlib` for both tools. Each wrapper has the form of the `fmt` wrappers. Reason: the existing pattern; both tools call the same Go code.
2. **2 new ready flags:** 1 for the reader wrappers of PR 1, 1 for JSON. The `bytes.Reader` and `strings.Reader` hooks have their own declaration files and do not use the flags of the `strings` and `bytes` text wrappers. Reason: that work is in progress on a parallel branch; a rebase then conflicts only on the list of flags and on the generated rule file, which is generated again.
3. **No field name in injected code.** `layout.go` finds with `reflect`: `buf`, `rd`, `r`, `w` of `bufio.Reader`; `s`, `i` of `bytes.Reader` and `strings.Reader`; the decoder fields of PR 2 and PR 3. A wrong layout or an unsupported Go minor turns the wrappers of that package off, with 1 log line.
4. **The `bufio` buffer is `Exposed` memory** (the design says so: `Peek` and `ReadSlice` return writable slices). Its labels use the 64 KiB snapshot area of the request. A move inside the buffer uses `RangeLog`, so it copies no snapshot bytes.
5. **Fast exit.** A wrapper first asks `MayHaveTaint` for its source and its destination. When both answers are false before and after the original, it writes nothing. Reason: the connection reader of `net/http` has clean bytes.
6. **When a wrapper works.** Its ready flag is on and the gate is Live. `(*bufio.Reader).fill` and `Read`, and the JSON decoder buffers, also work when the gate is Armed and the goroutine has a request owner. Reason: the first body read inside the call makes the gate Live.
7. **Functions with no hook, on purpose.** `(*bufio.Reader).ReadSlice`, `ReadLine` and `Peek` return a slice of the buffer (no copy). `WriteTo` passes the buffer to the writer. `Reset` needs no hook: the first read after it clears every old range of the buffer. `http.MaxBytesReader`, `io.TeeReader`, `io.MultiReader`, `io.LimitReader`, `io.ReadFull` and `io.Copy` pass the buffer of their caller to the inner reader.
8. **`ReadBytes` and `ReadString` are exact only for a result that was completely in the buffer** (4 KiB by default). For a longer result, only the last part keeps its ranges; the start has no range (a missed detection, in the known limits). Reason: Go copies the earlier parts with `bytes.Clone`, and an exact result needs a record for each reader across several `fill` calls. A line longer than the buffer is rare in a request handler.
9. **The test of reset and pooled readers has 2 steps.** PR 1 adds the `bufio` case with all its checks, and the decoder case with the check "no report with the source of the other request". PR 2 and PR 3 add to the decoder case the check that the values of the current request are detected. Reason: the decoder case needs the JSON wrappers to detect.
10. **The parity witness of the JSON v1 `refill` is in PR 2**, not in PR 1. Reason: it needs the `refill` wrapper. PR 1 adds its own witness (`bufio_reader_ranges`).
11. **JSON v2 checks are in PR 3.** The goroutine token of `Decode` exists only with JSON v2, so its test is in PR 3. The tests "JSON in a report", "JSON on writable memory" and "check of the destination type" get their v1 cases in PR 2 and their v2 cases in PR 3, where they are complete.
12. **A decoder buffer that the decoder allocated is `Private`.** The body hook keeps the recorded kind of its destination: a label on a private buffer takes no snapshot. Reason: `json.NewDecoder(r.Body).Decode` must not use the snapshot area. When a hook of the decoder rules is off, no decoder buffer is private.
13. **Multipart origin.** A wrapper of `mime/multipart.(*Reader).readForm` runs after the original, before the application gets the form. For each value of `Form.Value` (at most 64 values), it replaces the body origin of the current request by `http.request.multipart.parameter`, with the field name. It reads no map that the application can already write. `FormValue`, `PostFormValue` and `url.Values.Get` keep that origin. File names, part headers and `MultipartReader` keep the body origin.
14. **JSON variant.** The layout check finds the variant at init: a `json.Decoder` with a `dec` field is the v2 build. The hooks of the other variant match no function in that build, and the self-test expects only the hooks of the variant. So, on the go1.27 default build, the v1 cases of PR 2 skip until PR 3; the existing CI step with `GOEXPERIMENT=nojsonv2` runs them, with both tools.
15. **Trust rule in the tests.** The tests of labels on writable memory run with snapshots (the product behavior) and with the existing "no snapshots" test knob.

## 3. Supported JSON patterns (for approval)

These 20 of the 24 cells must be `detected` at the end of PR 3, with both tools, in the 3 JSON modes (Go 1.26 v1, Go 1.27 v2, Go 1.27 v1). Today 2 cells are `detected`.

| Decoding pattern | `net/http` | chi | `render.DecodeJSON` | Made possible by |
|---|---|---|---|---|
| `json.NewDecoder(r.Body).Decode` | detected | detected | detected | PR 2, PR 3 |
| `io.ReadAll` + `json.Unmarshal` | detected (today) | detected (today) | detected | PR 1 (`bytes.Reader`), PR 2, PR 3 |
| `http.MaxBytesReader` | detected | detected | detected | PR 2, PR 3 |
| `bufio.NewReader` | detected | detected | detected | PR 1, PR 2, PR 3 |
| `io.TeeReader` | detected | detected | detected | PR 2, PR 3 |
| `io.MultiReader` | detected | detected | detected | PR 2, PR 3. Only when all the bytes of the string come from 1 request |
| `gzip.NewReader` | safe miss | safe miss | safe miss | Decompressed bytes are new bytes (known limit) |
| One decoder for several documents | detected | detected | safe miss | `render.DecodeJSON` reads the body to its end at the first document |

Each PR generates the golden file and `_docs/json-coverage-matrix.md` again, and its description gives the cells that changed (also when no cell changed).

## 4. PR 1: `bufio` and the reader types

Branch `romain.marcadier/reader-taint-propagation`. Start: the head of `romain.marcadier/fmt-taint-propagation` (PR #126). Before the PR is linked in the stack, it is rebased onto the PR that is below it in the stack.

### 4.1 Hooks

| Hook point | Update |
|---|---|
| `(*bufio.Reader).fill` | Before the original: `Record` of the unread bytes `buf[r:w]`, then `Clear` of the buffer. After: `Apply` on the unread bytes at their new place (the start of the buffer). The bytes that the inner `Read` wrote keep only the labels that a hook set during the call. |
| `(*bufio.Reader).Read` | The wrapper reads `r`, `w` and the buffer before and after the original, and finds which path ran. Copy from the buffer: `Copy` of the `n` bytes into `p`. Direct read into `p`: `Record` and `Clear` of `p` before, `Apply` of the old ranges only on `p[n:]` after. A refill of the empty buffer: `Clear` of the buffer before. |
| `(*bufio.Reader).ReadBytes` | After the original: `Copy` of the last `min(len(result), r)` bytes of the result from the bytes before `r` in the buffer (decision 8). |
| `(*bytes.Reader).Read`, `ReadAt`; `(*strings.Reader).Read`, `ReadAt` | After the original: `Copy` of the `n` bytes from the source at the old offset into the destination. A clean source clears the destination. |

When the inner `Read` panics, the panic reaches the caller unchanged, and the buffer has no range (a missed detection).

### 4.2 Steps

1. The ready flag in `runtime_inject.go` (generate `orchestrion.yml` again), the layout entries, the rules for both tools.
2. The wrappers of 4.1, the self-test at init, the test knobs.
3. Drift goldens for go1.26 and go1.27: `fill`, `Read`, `ReadBytes`, `ReadSlice`, `collectFragments`, `reset`, and the 4 reader methods.
4. Sentinel witness `bufio_reader_ranges`, with its manifest lines.
5. The tests of 4.3, the matrix golden, and the 3 measures of 4.3 in the PR description.

### 4.3 Criteria and checks

"Both tools" means: the command with `go tool orchestrion go test`, and the same with otelc. Each test runs on go1.26 and go1.27.

| What it proves | Test | Where and what |
|---|---|---|
| A reset or pooled reader never keeps the old request | `TestResetReaderGetsNewOwner` | `_integration/otelc`, both tools. 2 open requests A and B. A `bufio.Reader` from a pool of 1 slot reads a part of A's body, then is `Reset` to B's body (the test asserts the same object). Distinct values, partly equal values, and a clean control. B's report has only B's source and B's bytes, A's report has nothing of B, and a value that B read is detected. The decoder case (1 `json.Decoder` on a reader that changes from A's documents to B's, with read-ahead): no report with the source of the other request (decision 9). |
| Reader patterns in a report | `TestReaderPropagationInReport` | `_integration/otelc`, both tools, real body and real SQL sink. `bufio` `Read` (small and large destination), `ReadBytes`, `ReadLine`, `Peek`; a body larger than the buffer; `bytes.NewReader` and `strings.NewReader` with `Read` and `ReadAt`; `MaxBytesReader`, `TeeReader`, `MultiReader`, `LimitReader`, `io.ReadFull`. Each case has a clean negative. |
| Exact ranges | `TestBufioRanges`, `TestReaderRanges` | `propagationtest`, woven. Ranges compared byte by byte with a table: slide with unread bytes, refill, direct read, short read, an inner reader with no hook that overwrites labelled bytes (the old ranges are gone), clean bytes over tainted bytes, a result longer than the buffer. |
| The wrappers do not change behavior | `TestReaderWrappersKeepBehavior` | `propagationtest`, woven. Results, errors, the sequence of inner `Read` calls and the panics are equal to values that an unwoven build made. A wrong layout (knob) and an unsupported minor turn the wrappers off, with the same results. |
| Circuit breaker | `TestCircuitBreaker` (extended) | A failure injected in the analysis code of `fill` and `Read`: same results as unwoven, the gate goes to Tripped. |
| No new heap escape; no extra allocation when off | `TestTextWrapperEscapes`, `TestTextWrappersAllocateLikeUnwoven` (extended to `bufio`, `bytes`, `strings` readers) | `-gcflags=all=-m=2`, woven against unwoven; `testing.AllocsPerRun`, tracking off. |
| Hooks are installed | `TestHooksInstalledSelfTest` (1 more removed rule: `fill`) and the sentinel | Both tools. |
| Off by default, old detections | `TestOffByDefault`, `TestKillSwitch`, weak hash and weak cipher tests | Stay green. |

In the PR description: the inlining report of the hooked functions; the cost of 1 HTTP request with tracking off against the base (`benchmarks/overhead`), with no pass or fail limit; the similarity scan against PR #39, #52 and #58.

## 5. PR 2: JSON v1

Base: the branch of PR 1.

Hooks: `(*Decoder).refill` (slide and grow: exact; a new array is recorded `Private`); `unquoteBytes` and `(*decodeState).valueQuoted` (mapped, with the scanners and the 64 KiB budget of `mapping.go`); `(*decodeState).literalStore` (the token rule: a string keeps its taint only when each byte of its raw token has an origin of the current request, in memory whose writes are all accounted for; else the output has no range); `(*decodeState).unmarshal` (the check of the destination type: when application code can run during the decode, the array of the input is marked exposed before the original runs). The check reads only the type, never the value; it stops after 1 024 types (then: exposed); answers are cached in a fixed table. Also: decision 12, drift goldens, the sentinel witnesses `json_decode_ranges` and `json_refill_ranges` (slide and grow).

| What it proves | Test (both tools) |
|---|---|
| JSON in a report (v1 cases) | `TestJSONPropagationInReport`, `_integration/otelc`: `Unmarshal` and `Decode` into struct fields, maps, slices and `any`; documents larger than 512 bytes; read-ahead; escaped strings (mapped) and plain strings (exact); the `,string` option |
| JSON on memory that the application can write (v1 cases) | `TestJSONOnWritableBuffers`, `_integration/otelc`: an overwrite with the same bytes of another request after `io.ReadAll`; `Decode` into a plain struct (private buffer); `string(body)` then a decoder on `strings.NewReader`; types with `UnmarshalJSON` and `UnmarshalText` methods that change their slice; a struct with an `any` field, empty and filled before the decode; a map that another goroutine writes during the decode (`-race`); a body larger than the first buffer. The serialized reports of both requests are checked |
| The check of the destination type (v1 cases) | `TestDestinationTypeCheck`, woven unit test: unmarshal methods on a pointer receiver, as a map key, in a recursive type, behind a pointer; interface types behind a pointer, a slice and a map value; 1 cached answer under concurrent lookups (`-race`); a full table; a walk that stops at its bound |
| Labels on shared or changed storage (new cases) | `TestLabelsOnSharedOrChangedStorage`: a transformed copy into immutable memory; private status needs its record; the memory kinds of a `strings.Builder`, a `fmt` buffer and a decoder buffer; a mark does not stay after a failed update |
| Reset and pooled readers (decoder case, v1) | `TestResetReaderGetsNewOwner`: the values of the current request are detected |
| Split strings | `TestJSONCoverageMatrix`: an escaped string split across 2 bodies has no taint, also when 1 request is not analyzed |

Other checks: the behavior table against unwoven results (callbacks run once, panics reach the caller); the escape check and the allocation test with `encoding/json`; the matrix delta; the CI step with `GOEXPERIMENT=nojsonv2` runs the 5 tests of this table (decision 14).

## 6. PR 3: JSON v2 and the final matrix

Base: the branch of PR 2.

Hooks: `jsontext.(*decoderState).fetch` (slide, grow, and the `bytes.Buffer` alias); `jsontext.(*Decoder).ReadValue` and `UnreadBuffer`; `jsonwire.AppendUnquote` (mapped); `v2.makeString` (the token rule and the string cache: a cached string is returned only when its ranges are equal to the ranges of the input; else a new string); `v2.Unmarshal` (the check of the destination type); `encoding/json.(*Decoder).Decode` of the v2 build. `Decode` stores a one-shot token (the address of its inner decoder) in a new field of the goroutine; `ReadValue` on that decoder consumes it when it starts, and only then can `fetch` record a new array as `Private`. Every other call of `ReadValue` or `UnreadBuffer` marks the buffer exposed. The field is cleared when the goroutine ends and when Go uses its structure again; a nested `Decode` saves and restores it; no `recover`.

| What it proves | Test (both tools) |
|---|---|
| The final matrix | `TestJSONCoverageMatrix`: the 20 cells of section 3 are `detected` in the 3 modes; the 4 others are `safe miss`; no wrong report. `TestTableIsUpToDate` passes. The PR description gives the delta against the baseline |
| The goroutine token of `Decode` | `TestDecodeInternalCallToken`, woven unit test: the token is consumed before any reader or callback runs; a panic in the body reader reaches the application, and a later direct `ReadValue` on that goroutine exposes the buffer; a nested `Decode` in a reader and in an `UnmarshalJSON` method restores the outer value; a goroutine that ends with a token leaves no token to the next one; with each hook of the decoder rules off in turn (knob), no buffer is private |
| JSON in a report, JSON on writable memory, destination type (v2 cases; complete here) | The 3 tests of PR 2, plus: `fetch` slide, grow and `bytes.Buffer` alias; the string cache (tainted then clean, clean then tainted, different partial ranges on equal text; both live strings are checked); a `bytes.Buffer` changed through `Bytes()` before `UnmarshalDecode`; a direct `jsontext.NewDecoder(r.Body).ReadValue()`; unmarshal functions in the options (checked on each call) |
| Reset and pooled readers (decoder case, v2) | `TestResetReaderGetsNewOwner` |

Other checks: the sentinel witness `jsonv2_decode_ranges`; the peak memory of a woven go1.27 build of the integration module against the base, in the PR description; the CI step that runs the matrix with `GOEXPERIMENT=nojsonv2` stays.

## 7. PR 4: multipart forms, and the checks across all wrappers

Base: the branch of PR 3. It needs the `bytes.Buffer` hooks of the `strings` and `bytes` PR, which is lower in the stack.

Code: the `readForm` wrapper of decision 13; `relabel` accepts a value that 1 or more adjacent ranges with the body origin of the current request cover completely; the multipart origin is in the `instrumented.source` metric, and `executed.source` counts 1 for each form value that the hook visits.

| What it proves | Test (both tools) |
|---|---|
| Multipart source | `TestMultipartFormFieldSource`, `_integration/otelc`: `FormValue`, `PostFormValue` and a direct read of `MultipartForm.Value` give 1 finding with the origin `http.request.multipart.parameter` and the field name; a value larger than the `bufio` buffer; a field with the same name in the query string keeps its own origin; a file part gives no multipart origin; 2 open requests; the 2 telemetry counts |
| The 2 tools give the same findings | `TestToolParityOfFindings`: for each scenario of the suite, each tool gives 1 finding or more, and the findings are equal (type, file and line, evidence, sources) |
| Parity witnesses | `TestParityWitnesses`: allocator reuse, runtime copy, `io.ReadAll` in several chunks, `refill` slide and grow, with both tools |
| Wrappers never change behavior | `TestWrappersKeepBehavior`, woven unit and integration: for each wrapper of the stack, the results, the sequence of reads and callbacks, and the panics are equal to unwoven; a layout knob turns each wrapper off. `ReadString` through a `strings.Builder` is a case here |
| No extra allocation when off | `TestNoExtraAllocationsWhenOff`: each runtime hook and each wrapper, in the states Off, Armed and Live with clean inputs, against an unwoven build plus the approved deltas (`testdata/approved-escapes.txt`); a negative control (a test hook that makes a value escape) fails the check |

## 8. Checks before each push

- `gofmt -l .` prints nothing; the `golangci-lint` commands of `CONTRIBUTING.md` pass.
- `go tool orchestrion go test -shuffle=on ./...` and `scripts/otelc-test.sh -shuffle=on` pass in the root module.
- `go -C _integration/otelc tool orchestrion go test -shuffle=on . ./internal/...` passes, and the same with otelc. The sentinel passes with both tools.
- CI: each required job passes on go1.26 and go1.27 with both tools. The gotip jobs are a signal only.

## 9. Known limits that this work adds to the documentation

- A body read through `Exposed` memory (`io.ReadAll`, `bufio`) is labelled for its first 64 KiB; later bytes give no finding. `json.NewDecoder(r.Body).Decode` has no such limit.
- `ReadBytes` and `ReadString` of a line longer than the buffer; `bufio.Scanner` (no hook: a token is detected only before the scanner moves its buffer); `io.Pipe`; `gzip` and other readers that make new bytes.
- JSON: a string with bytes of 2 requests; a decode into a type that can run application code reports only when the bytes did not change; third-party decoders.
- Multipart: a field after the first 64 KiB of the body (for example after a file) gives no finding. More than 64 values in a form, file names, part headers and `MultipartReader` keep the origin `http.request.body`.
- Unsupported Go minors: the wrappers of this plan are off.
