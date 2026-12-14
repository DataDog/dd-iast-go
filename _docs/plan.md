# Plan: recognize the SQL sanitizers of lib/pq and pgx

**Outcome.** A tainted value that goes through a SQL sanitizer of `lib/pq` or `pgx` does not report SQL injection. The raw value still reports.

**Main risk.** This work adds 1 write operation to the taint store in the woven runtime (`runtime_inject.go`). A defect there can corrupt taint data. The operation is a copy of the structure of `Clear`, it never blocks, and it removes all taint of the object when it fails.

**Size.** 1 pull request. About 250 lines of runtime code, 150 lines of Go code, 2 rule packages, and the tests.

## 1. What exists, and what is new

Exists (do not write again):

- Each range has a `marks` byte. `heapranges.SQLInjectionMark` is defined. `Ranges` returns the marks.
- `Copy` (runtime concatenation and conversions, `fmt` `%s`) keeps the marks. `Map` drops them. A range in the conflict state, and a range of exposed memory whose bytes changed, read with no mark.
- The SQL sink ignores a marked range, and writes `secure_marks: ["SQL_INJECTION"]` on its value part (`internal/injection/taint.go`).
- The chi rules (`instrumentation/chi`) give the model of a hook in a third-party package: this module does not import the package; the woven code calls into this module through `//go:linkname`.

New:

- No code can set a mark today. This plan adds the operation `heapranges.Mark`.
- The wrappers of the 5 sanitizers, for both tools.
- The drivers in the test module `_integration/otelc` only.

## 2. The sanitizers

Checked in `lib/pq` v1.12.3 and `pgx` v5.13.0. These are the versions that the tests use.

| Function | Output | New memory? |
|---|---|---|
| `pq.QuoteIdentifier(name string) string` | `"name"`, with `"` doubled | Always (a concatenation) |
| `pq.QuoteLiteral(literal string) string` | `'literal'`, or ` E'literal'` with `\` doubled | Always (a concatenation) |
| `pq.BufferQuoteIdentifier(name string, buffer *bytes.Buffer)` | The same as `QuoteIdentifier`, appended to `buffer` | The appended bytes |
| `pgx.Identifier.Sanitize() string` | `"part"."part"` | Always, when it has 1 part or more |
| `(*pgconn.PgConn).EscapeString(s string) (string, error)` | `s` with `'` doubled, no quotes around | **No** when `s` has no `'`: the function returns `s` itself. The wrapper then returns a marked copy (decision 8) |

## 3. Decisions

Each decision has its reason. None is open.

1. **A new runtime operation, `Mark`.** `heapranges.Mark(p unsafe.Pointer, n uintptr, marks uint8) bool` adds the mark bits to each range of `[p, p+n)` that has a known origin. Reason: the mark must be published together with the ranges (1 atomic change of the object entry). A read of the ranges followed by a second write would let a concurrent write be lost.
2. **`Mark` follows the structure of `Clear`.** It loads the range chain, splits the ranges at `p` and `p+n`, adds the bits, builds a new chain, and publishes it with a compare-and-swap (4 attempts). It does not touch bytes outside `[p, p+n)`. Reason: small strings can share 1 allocator block, so a mark on the whole object would mark a different string.
3. **A failure of `Mark` poisons the object.** More than 64 ranges after the split, no free record, or 4 lost compare-and-swap attempts: the object gets the poison entry (no origin, no mark). Reason: the design forbids a partial mark. The result is a missed finding, never a wrong "safe" mark on raw data.
4. **`Mark` does not mark these ranges:** unknown origin, conflict state. It keeps the snapshot of a range of exposed memory. Reason: only data with a known request can be made safe; the read path already drops the mark when the bytes changed.
5. **Location.** Go code: `internal/taint/sanitizers` (the functions that the woven code calls). Rules: `instrumentation/pq` and `instrumentation/pgx`, each with `orchestrion.yml`, `otelc.yml` and its `otelc_decl_*.go` files. `orchestrion.tool.go` imports the 2 rule packages. Reason: 1 rule package for each instrumented library, as for chi.
6. **Wrapper form: the chi form.** The woven prologue loads 1 flag (`sanitizers.ready`). When the flag is on and the bypass token is not set, the prologue sets the token, calls the original function, calls the post-hook with the input and the output, and returns the output. Reason: the original body always runs, and the cost when off is 1 atomic load.
7. **`ready` is on only when taint tracking is on and the gate is live**, as for the source hooks. The circuit breaker turns it off.
8. **The post-hook marks the output only when all of these are true:** the call succeeded (`EscapeString`: `err == nil`); the output does not overlap the memory of an input (for `Sanitize`: of each part); `heapranges.Any` is true for the output. Reason: design rule. **When `EscapeString` returns its input unchanged** (a value with no `'`, the most frequent case), a mark would mark the raw value. So, when that input is tainted, the post-hook makes a new string with the same bytes, copies the ranges to it with `heapranges.Copy`, marks it, and the wrapper returns this copy in place of the input. Reason: without the copy, the correct use of `EscapeString` on a value with no quote reports a finding (a false positive), and the code that ignores the result cannot be told apart from it. The copy costs 1 allocation of the length of the value, only when taint tracking is on and the value is tainted. A string is immutable, so the application sees the same value. When the copy of the ranges or the mark fails, the wrapper returns the original output with no mark.
9. **`BufferQuoteIdentifier`.** The prologue reads `buffer.Len()` before the call. The post-hook marks the bytes `buffer.Bytes()[before:]`. When `buffer` is nil, the prologue does nothing and the original runs (and panics as before). Reason: the application must see the same behavior.
10. **Bypass tokens 120 to 124.** Reason: the 3 pull requests that are in work at the same time take the next free numbers after 54; a far range gives no collision at rebase. The token registry test gets the 5 new lines.
11. **The post-hooks are `//go:noescape` and take strings and slices by value.** Reason: no new heap escape and no allocation in the caller. The post-hook of `EscapeString` returns `(copy string, ok bool)` and never returns one of its arguments (the copy is always new heap memory), so `//go:noescape` stays correct. The wrapper returns the copy only when `ok` is true.
12. **No new telemetry metric.** Reason: a sanitizer is not a source, a sink or a propagation, and the IAST telemetry has no metric for sanitizers. The sink metrics do not change.
13. **The rules match the name, the receiver and (where the tool can) the signature.** Reason: a driver version with a different function is not woven. Remaining risk: under otelc, a future driver release that changes one of these 5 signatures gives a compile error. Both modules keep their public API inside a major version, so this risk is low; it goes into the known limits.
14. **The SQL context is not checked** (design). An identifier sanitizer used for a literal is "safe". This is in the known limits already.
15. **The drivers are only in `_integration/otelc/go.mod`.** A test checks that the `go.mod` of the root module has no `lib/pq` and no `pgx`.
16. **Tests need no PostgreSQL server.** The sanitizers are plain functions. The query goes to `database/sql` with the fake driver of the existing tests. The `PgConn` for `EscapeString` comes from `pgconn.Construct` on one end of a `net.Pipe`, with `pgconn.ParseConfig` defaults and the 2 parameter statuses that `EscapeString` reads (checked: this works with v5.13.0).
17. **Base branch.** The work starts on the `fmt` propagation branch (#126). 3 of the 5 sanitizers build their output with `strings.Replace`, `strings.Join` or `bytes.Buffer.WriteString`, whose hooks come with the `strings` and `bytes` pull request. So the pull request is rebased onto the `strconv` and `net/url` pull request (which is above `strings` and `bytes`) before it leaves draft, and all checks of section 6 run again after the rebase.

## 4. Steps

1. `runtime_inject.go`: `ddiastPrepareMark` and `ddiastMark` (linkname `wovenMark`), with a failure knob `ddiastKnobFailMark` as for `Clear`, `Set`, `Copy`. Run `go generate ./internal/taint/heapranges` (this writes `orchestrion.yml`); update `otelc.yml` and the drift data of the runtime file.
2. `internal/taint/heapranges/write.go`: `Mark`, with a `[64]writeRange` scratch array on the stack. `heapranges_inject.go`: bind `runtimeMark`.
3. Unit tests of `Mark` in `heaprangestest/internal/initprog` (woven test program), section 5.1.
4. `internal/taint/sanitizers`: `ready`, `Enter(token uint8) bool`, `SQLString(in, out string)`, `SQLStrings(in []string, out string)`, `SQLEscaped(in, out string, err error)`, `SQLBuffer(in string, appended []byte)`. Unit tests with no weaving: the overlap check and the conditions of decision 8.
5. `instrumentation/pq`: 3 rules, both tools. `instrumentation/pgx`: 2 rules (packages `pgx/v5` and `pgx/v5/pgconn`), both tools. Imports in `orchestrion.tool.go`.
6. `_integration/otelc/go.mod`: add `github.com/lib/pq` v1.12.3 and `github.com/jackc/pgx/v5` v5.13.0. Update `LICENSE-3rdparty.csv` if the license check asks for it.
7. Integration tests, section 5.2. Sentinel: witness `sql_sanitizer_marks`, and its 4 lines in `hooks.manifest`.
8. Token registry test: tokens 120 to 124.
9. Rebase onto the `strconv` and `net/url` pull request; run section 6; link the pull request into the stack.

## 5. Checks

### 5.1 `Mark` (woven unit tests)

| What it proves | Test |
|---|---|
| A mark on a whole string; a mark on the middle of a range splits it in 3 and marks 1 part | `TestMarkRanges` |
| 2 small strings in 1 allocator block: the neighbor has no mark | `TestMarkKeepsNeighbors` |
| Unknown and conflict ranges get no mark; a second `Mark` changes nothing | `TestMarkSkipsUnknownAndConflict` |
| Exposed memory: the mark is read while the bytes are equal to the snapshot, and not after a write | `TestMarkOnExposedMemory` |
| Each failure (the knob, no free record, 65 ranges) leaves the object with no origin and no mark | `TestMarkFailurePoisons` |
| `Mark` with the gate off, on a stack address and on a clean object does nothing and returns false | `TestMarkDoesNothingWhenOff` |
| Concurrent `Mark`, `Copy` and `Clear` on 1 object: each read is a state before or after one of them (race detector on) | `TestMarkConcurrentWrites` |

### 5.2 Sanitizers end to end (`_integration/otelc`, both tools)

The source is a `net/http` request parameter. The sink is `database/sql` with the fake driver.

| Criterion (plain words) | Test |
|---|---|
| Correct uses give no finding: each of the 5 sanitizers (`EscapeString` inside quotes), the output copied into the query with `+`, `fmt.Sprintf` and `strings.Builder`, for a value with `'`, `"` and `\` and for a value with none (for `EscapeString`, the value with none is the case of the marked copy). Each case also reads the ranges of the query and requires a range with a known origin and the mark. So a case cannot pass because the taint was lost. | `TestSQLSanitizersSuppressFindings/correct` |
| Ignored result: the code calls `EscapeString(v)`, ignores the result, and puts `v` in the query: a finding, for `v` with a quote and for `v` with none. Also when `EscapeString` returns an error. | `…/ignored-result` |
| `EscapeString` of a tainted value with no `'`: the result is equal to the input, it is new memory, and it has the mark; the input has no mark. With a clean value, and with taint tracking off, the result is the input itself (no allocation). | `…/unchanged-input` |
| Equal text: a raw parameter whose text is equal to the sanitized output of another parameter of the same request: a finding. | `…/equal-text` |
| Raw value and its sanitized copy in 1 query: 1 finding; the raw part has no `secure_marks`; the sanitized part has `secure_marks: ["SQL_INJECTION"]`. For each of the 5 sanitizers. | `…/raw-and-sanitized` |
| Positive control: for each sanitizer case, the same value with no sanitizer gives a finding. | `…/positive-control` |
| A transform after the sanitizer drops the mark: `strings.ToUpper(pq.QuoteLiteral(v))` reports (known limit, documented). | `…/transformed` |
| Feature off: each sanitizer returns the same text as with no weaving; `testing.AllocsPerRun` gives the same fixed table of counts in the unwoven build and in the woven build; no finding. | `TestSQLSanitizersWhenOff` |
| The root module does not import the drivers. | `TestRootModuleHasNoDriver` |
| A woven build has the 5 hooks. | Sentinel witness `sql_sanitizer_marks` |

Commands for the main criterion:

```
go -C _integration/otelc tool orchestrion go test -shuffle=on -run '^TestSQLSanitizersSuppressFindings$' . ./internal/...
go -C _integration/otelc tool otelc go test -shuffle=on -run '^TestSQLSanitizersSuppressFindings$' . ./internal/...
```

## 6. Checks before each push

1. `gofmt` on each changed Go file; the `golangci-lint` commands of `CONTRIBUTING.md` (root module and `_integration/otelc`).
2. `go test ./...` (not woven): the existing tests and the unwoven half of `TestSQLSanitizersWhenOff` pass.
3. `go tool orchestrion go test -shuffle=on ./...` and `scripts/otelc-test.sh -shuffle=on`.
4. The 2 `_integration/otelc` commands of `CONTRIBUTING.md` (all tests and the sentinel), with both tools, on Go 1.26 and Go 1.27.
5. The existing weak hash, weak cipher and deduplication tests pass, and taint tracking stays off by default.
6. `go generate ./internal/taint/heapranges` changes no file.
7. The similarity scan against pull requests #39, #52 and #58 finds no copied code.

## 7. Not in this pull request

- Sanitizers of other drivers. `database/sql` has none, and `go-sql-driver/mysql` exports none.
- A check of the SQL context of a sanitized value.
- A new telemetry metric.

## 8. Known limits that this work adds to the documentation

- A sanitizer mark follows exact copies only. A transform that changes bytes drops it (possible false positive).
- An identifier sanitizer used for a literal, or `EscapeString` output used with no quotes, is treated as safe (possible missed finding).
- A sanitized value whose mark could not be written loses its taint (possible missed finding on that value).
- Tested with `lib/pq` v1.12.3 and `pgx` v5.13.0. Under otelc, a driver release that changes the signature of a sanitizer needs a new release of this module.
