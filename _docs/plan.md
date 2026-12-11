# Plan: propagate taint through the standard library text functions

**Outcome.** A value that `fmt`, `strings`, `bytes`, `strconv` or `net/url` builds from tainted request data keeps its taint and its source. An SQL or command injection through these functions is reported, and a clean value is not.

**Delivery.** 3 pull requests, one on top of the other. This plan covers the 3, with 1 section for each. The owner approves it once.

| PR | Title | Content |
|---|---|---|
| 1 | `feat(iast): propagate taint through fmt` | The shared parts, and the `fmt` hooks |
| 2 | `feat(iast): propagate taint through strings and bytes` | The `strings` and `bytes` hooks |
| 3 | `feat(iast): propagate taint through strconv and net/url` | The `strconv` and `net/url` hooks |

**Main risk.** The `fmt` hooks are on the path of each `Sprintf` call, also when taint tracking is off. The cost when off is 1 flag load for each buffer write, and `(*buffer).write` and `writeString` can stop being inlined. The PR measures and reports this cost. There is no pass or fail limit (design section 1.5.3, rule 8).

**Contract.** `_docs/design/taint-tracking-v0.md`, sections 1.5.1, 1.5.2, 1.5.3, 1.9, 1.10.5 and 3.1. This file is in the draft PR only for the review of the plan. It is deleted before the PR leaves draft.

> **Rule for the code.** Code, comments, test names, test data, golden files, generated files, CI job names, the hook manifest, commit messages and PR descriptions never contain a criterion identifier, a section number or a decision number. Write what the code does.

## 1. What exists, and what is new

Exists (do not write again):

- `heapranges.Copy`, `Map`, `Clear`, `Ranges`, `MayHaveTaint`. `Map` has segments (`SegmentExact`, `SegmentUnknown`, `SegmentSensitive`), at most 1 024 segments and 4 inputs for each call, and a 64 KiB budget for the snapshot comparisons.
- The `io.ReadAll` wrapper in `internal/taint/propagation`, with its rules in `instrumentation/stdlib`. It gives the pattern: a ready flag in the runtime, a bypass token, a self-test at init, a drift golden for each Go minor.
- Origins carry a "sensitive" bit (bit 54). The sink reads it. No code sets it for a source.
- The sentinel with its manifest (`_integration/otelc/internal/testdata/sentinel`), and `TestCircuitBreaker` in `internal/taint/heapranges/heaprangestest`.

New in PR 1 (shared by the 3 PRs): the list of supported Go minors, the layout check, the scanners of the mapped transforms with their scan budget, the code that sets the sensitive bit, the escape-analysis check of the text wrappers, and the test that proves that the hooks are installed.

## 2. Decisions

Each decision has its reason. None is open.

1. **Location.** Go code: `internal/taint/propagation`, 1 file for each standard library package (`fmt.go`, `strings.go`, …), plus `mapping.go`, `layout.go` and `minors.go`. Rules: `instrumentation/stdlib` (`orchestrion.yml`, `otelc.yml`, 1 `otelc_decl_<package>.go` for each package). Reason: this is where the `io.ReadAll` wrapper is; both tools call the same Go code.
2. **Wrapper form.** The form of the `io.ReadAll` hook: the prologue loads 1 ready flag in the runtime (1 flag for each hooked package) and calls a slow path that is not inlined. The slow path records the state, calls the original with a bypass token, then updates the ranges. The prologue has no `defer`, no closure and no interface conversion. Reason: the original body always runs, and a small function keeps the best chance to stay inlined.
3. **When a wrapper works.** The ready flag of its package is on (not woven, a failed self-test, a wrong layout or an unsupported minor turn it off), and the gate is Live. It works on a goroutine with no request owner too, and passes `GoroutineOwner()` (possibly none) to `Copy` and `Map`. Reason: a clean write must clear old ranges on every goroutine.
4. **No field name in injected code.** Injected code passes `unsafe.Pointer` of the receiver. `layout.go` finds the offsets with `reflect` at init. For `fmt`, a probe `Formatter` gets the printer as its `fmt.State`: `reflect.TypeOf(state).Elem()` is the printer type. Checked fields: `buf` and `fmt` of the printer; `buf`, `wid`, `prec`, `intbuf` and the flags `widPresent`, `precPresent`, `minus`, `plus`, `sharp`, `space`, `zero` of the formatter. A missing field or a different type turns the `fmt` wrappers off, with 1 log line and the probe-failure counter. Reason: a field change in a Go release must not break a customer build or write to wrong memory.
5. **Supported minors.** `minors.go` has the list `go1.26`, `go1.27`. On another minor, the wrappers of this plan are off; `io.ReadAll` stays on. Consequence: on gotip, the tests of this plan skip, and the manifest has no `tip` line for these hooks.
6. **The `fmt` buffer is `Private` memory.** Reason: only `fmt` writes it, and an `io.Writer` must not change or keep the slice that it gets. `Exposed` would use the 64 KiB snapshot area of the request for each `Sprintf`.
7. **Scan budget.** A mapped wrapper scans at most 64 KiB of input for each call. It sends at most 1 024 segments in each `Map` call and makes more calls for a longer input. After the budget, the rest of the output is 1 `SegmentUnknown` segment. When the mapping does not give the real output length, the whole new output is unknown.
8. **Sensitive bit.** `owner.addSource` sets the bit on the origin when the source name matches `DD_IAST_REDACTION_NAME_PATTERN` or the value matches `DD_IAST_REDACTION_VALUE_PATTERN`. Reason: after a mapped transform, a byte can have a sensitive contributor that is not its origin.
9. **`fmt.Append`, `Appendf`, `Appendln` have no hook.** They copy into the slice of the caller with the built-in `append`. They are not in the hook table of the design. Result: a missed detection, written in the known limits. The same for `%v` and `%d` of a `[]byte` (the design names it).
10. **`%q` is mapped in the output buffer by the `fmtQ` wrapper.** The quote scanner is in `mapping.go`; PR 3 uses it for `strconv`. In PR 3, the `strconv.AppendQuote` wrapper can put ranges on the scratch array of the printer (`intbuf`), which later holds the digits of a number. So, from PR 3, the `fmtQ` wrapper clears the ranges of `intbuf` after the original returns, and the `(*pp).free` hook clears them too. Reason: a number printed after a `%q` must not get taint (false positive).
11. **`bytes.Buffer.Reset` and `Truncate` clear the ranges of the bytes that they drop** (PR 2), only when `MayHaveTaint` is true. Reason: `WriteByte` and `WriteRune` have no hook, and they can write clean bytes over old tainted bytes. The design asks for this result ("a write of clean bytes clears the ranges of the bytes that it overwrites").
12. **Analysis code does not call `fmt`.** The slow paths never log and never format. A circuit breaker trip from inside a `fmt` wrapper logs after the gate is Tripped, so the wrappers are off at that time. A test proves it.

## 3. PR 1: shared parts and `fmt`

Branch `romain.marcadier/fmt-taint-propagation`. Base: `romain.marcadier/net-http-request-source-tests` (PR #124).

### 3.1 Steps

1. `minors.go`, `layout.go`, `mapping.go` (segment builder, scan budget, the quote scanner and the hex scanner), with unit tests that need no weaving.
2. The sensitive bit in `owner.addSource`, with a unit test.
3. The ready flag of `fmt` in `runtime_inject.go` (then generate `orchestrion.yml` again), and the `fmt` rules for both tools.
4. The `fmt` wrappers (table 3.2), the self-test at init, and the knobs for the tests.
5. Drift goldens: 1 hash for each hooked function and for each function that a wrapper depends on (`pad`, `padString`, `truncateString`, `fmtS`, `fmtBs`), for go1.26 and go1.27, in `internal/taint/propagation/testdata`.
6. Sentinel: witness `fmt_sprintf_ranges` (a `Sprintf` of a labelled value keeps its ranges), with 1 manifest line for each of the 4 platforms and each of the 2 minors.
7. The escape-analysis check, the inlining report and the allocation test (3.4).
8. The tests of 3.3 and 3.4.

### 3.2 The `fmt` hooks

| Hook point | Update after the original returns |
|---|---|
| `(*buffer).write`, `writeString` | `Copy` of the written bytes to their place in the buffer. The runtime hook of the slice growth already moved the old content. |
| `(*fmt).writePadding` | When the buffer moved (it uses the built-in `copy`): `Copy` of the old content. Then `Clear` of the padding bytes. |
| `(*fmt).fmtSbx` (`%x`, `%X`) | `Map`: each input byte gives its 2 digits. The prefix, the separators and the padding are clean. The place of the digits comes from the flags, the width and the precision. |
| `(*fmt).fmtQ` (`%q`) | Back-quoted output: nothing (the copies are already exact). Other output: `Map` from the quote scanner. The place of the text comes from the width and the `minus` flag, and the wrapper checks the 2 quote characters. |
| `(*pp).free` | `Clear` of the buffer that goes back to the pool, when `MayHaveTaint` is true. |

`Sprintf`, `Sprint`, `Sprintln` and `Errorf` end with `string(buf)`, which the runtime hook copies exactly. `Fprintf` passes the buffer to the writer.

### 3.3 Criteria and their checks

"Both tools" means: the command with `go tool orchestrion go test`, and the same with otelc (`scripts/otelc-test.sh` for the root module). Each test runs on go1.26 and go1.27.

| Criterion (plain words) | Test | Where and what |
|---|---|---|
| Negative controls | `TestNoFindingOnCleanValues` | `_integration/otelc`, both tools. No finding for: constants; clean values; `strconv.Atoi` then `Itoa`; a prepared statement with bound arguments; a `String()` that returns a constant; `%T`, `%p`, `%.0s`, and `%v` and `%d` of a tainted `[]byte`. Each case has a positive control in the same handler (`%s` of the same value reports). |
| Circuit breaker | `TestCircuitBreaker` (extended) | `internal/taint/heapranges/heaprangestest` and `internal/taint/propagation/propagationtest`, both tools. 1 subprocess for each state (Armed, Live, Tripped). A knob injects a failure in the analysis code of a `fmt` wrapper, before and after a `Formatter` callback. The output text and the number of callback calls are equal to the unwoven values. A panic of the callback has the same effect as unwoven. The gate goes to Tripped and never back to Live. The log of the trip makes no recursion. |
| Bounded runtime work | `TestBoundedRuntimeWork` | `internal/taint/heapranges/heaprangestest`, woven, both tools. It runs the existing counted scenarios of the sweep (1 024 dead tainted objects; 10 000 cleanups on 1 object) and of the refill flag. New case: `%q` of a 1 MiB value with escapes of different widths: the scanner reads 64 KiB (a knob counts the bytes), the rest of the output is unknown, and the text is equal to the unwoven text. |
| Proof that the hooks are installed | `TestHooksInstalledSelfTest` | `_integration/otelc`, both tools. In a copy of the module, the test removes 1 rule from the rule file of the tool, for each kind: a runtime lowering, the `fmt` wrapper, a sink, a dd-trace-go server wrapper. In each build: the package is still woven; the self-test (or the check at the first server span) finds the missing hook; taint tracking is off, or only that wrapper is off; 1 log line names the hook; the application answers and the weak hash detection works. The probe SQL driver does nothing, and the probe command starts no process. |
| Text propagation in a report (`fmt` cases; the criterion closes in PR 3) | `TestStandardLibraryTextPropagationInReport` | `_integration/otelc`, both tools, real source and real SQL sink. `%s`, `%v`, width, precision, `%q`, `%x`, a `Stringer` and a `Formatter` that give tainted bytes, a tainted format string. The report has the exact tainted parts and their sources. |

### 3.4 Other checks of PR 1

| Check | Test or artifact |
|---|---|
| `%q` and `%x` output is mapped, for each flag, width and precision; a wrong length gives unknown | `TestFmtMappedVerbs` in `propagationtest` (ranges compared byte by byte with a table) |
| Padding and a moved buffer keep exact ranges; a pooled buffer has no old range | `TestFmtExactCopies`, `TestFmtPooledBufferIsClean` |
| A wrong layout or an unsupported minor turns the `fmt` wrappers off, and `Sprintf` gives the same text | `TestFmtLayoutCheck`, `TestFmtUnsupportedMinor` (knobs) |
| Callbacks run once; the result is equal to unwoven | `TestFmtKeepsBehavior` (a table of 200 formats against expected text that an unwoven build made) |
| The sensitive bit stays through `%x` | `TestSensitiveSourceStaysSensitive` |
| No new heap escape | `TestTextWrapperEscapes`: `-gcflags=all=-m=2` of `fmt`, woven against unwoven; a new escape line fails, unless it is in `testdata/approved-escapes.txt` with its reason |
| No extra allocation when off | `TestTextWrappersAllocateLikeUnwoven`: `testing.AllocsPerRun` of 10 `Sprintf` shapes, tracking off, equal to the unwoven numbers |
| Inlining report | `-gcflags=-m` of `fmt`: the PR description lists the hooked functions that are no longer inlined, with the measured cost (`benchmarks/overhead`, tracking off) |
| Off by default, kill switch, old detections | `TestOffByDefault`, `TestKillSwitch`, and the weak hash and weak cipher tests stay green |
| Clean-room | The similarity scan against PR #39, #52 and #58, with its result in the PR description |

## 4. PR 2: `strings` and `bytes`

Base: the branch of PR 1.

Hooks (design table 1.5.2): `(*strings.Builder).Write`, `WriteString`, `grow`; `strings.Repeat`, `ToUpper`, `ToLower`, `Map`, `(*Replacer).Replace` and `WriteString`; `(*bytes.Buffer).Write`, `WriteString`, `ReadFrom`, `grow`, `Reset`, `Truncate`; `bytes.Join`, `Repeat`, `Replace`, `ToUpper`, `ToLower`, `Map`.

- The `Builder` buffer is `Private`. The `Buffer` storage and each new `[]byte` result are `Exposed` (the application can write them).
- `ToUpper`, `ToLower`, `bytes.Replace`: mapped, with the scanners and the budget of PR 1. `ToUpper` and `ToLower` replace what the inner `Map` wrapper wrote.
- `Map`: an observer of the callback. Only the identity alias and the prefix that Go copied keep an origin. Each byte that the callback made is unknown and sensitive, also for a clean input.
- `Replacer`: the new output is unknown.
- `ReadFrom` works when the gate is Armed or Live and the goroutine has an owner (taint can appear during the call).
- Each hooked function gets its drift hash, its line in the escape check, and its sentinel witness (`strings_builder_ranges`, `bytes_buffer_ranges`).

| Criterion (plain words) | Test (`_integration/otelc`, both tools) |
|---|---|
| Replace functions and templates | `TestReplaceFunctionsAndTemplates`: `strings.Replace` and `ReplaceAll`, `bytes.Replace` and `ReplaceAll` (no match, `n = 0`, empty `old`), a tainted template with a constant `new`, `strings.Title`, `text/template` and `html/template` into a `Builder`; 2 tainted parts keep their 2 sources |
| A `Builder` view after address reuse | `TestBuilderViewAfterAddressReuse`: a clean value at the address of a dead tainted value has no range (the test asserts the equal address); a `Builder` reused in 2 requests gives no finding with the old source |
| A `Buffer` over a recycled slice | `TestBufferOverRecycledSlice`: a live backing array of request A, reused by request B through `Write` (ranges cleared) and through `copy` (A's ranges stay, foreign for B); overlapping copies; clean rewrites of equal length, also `WriteByte` after `Reset` |
| Text propagation in a report (`strings` and `bytes` cases) | `TestStandardLibraryTextPropagationInReport`: `Builder`, `Buffer` with a clean overwrite, `Join` with a tainted separator, case changes (ASCII and Unicode), the 2 `Map` cases of the design, `Replacer` |

Other checks: `TestMapCallbackRunsOnce` and `TestMapCallbackPanicReachesCaller` (unit, woven); the behavior table against unwoven text; the allocation test and the escape check with the new packages; the inlining report of `(*Builder).WriteString`.

## 5. PR 3: `strconv` and `net/url`

Base: the branch of PR 2.

Hooks: `strconv.quoteWith`, `unquote`, `AppendQuote`, `AppendQuoteToASCII`, `AppendQuoteToGraphic`; `net/url.unescape`, `escape`. All mapped, with the scanners and the budget of PR 1. When `unescape` or `escape` returns its input, the hook does nothing (the alias is not widened). The `intbuf` clear of decision 10 is in this PR.

| Criterion (plain words) | Test (`_integration/otelc`, both tools) |
|---|---|
| Text propagation in a report (all cases; it closes here) | `TestStandardLibraryTextPropagationInReport`: `strconv.Quote` and `Unquote`, `url.QueryUnescape`, `PathEscape`, an output byte with contributors from 2 sources of 1 request (first source), from 2 requests (unknown), and with 1 sensitive contributor (redacted) |
| The same value from 2 sources of 1 request | `TestSameValueFromTwoSources`: `GET /users/42?id=42`; the path parameter, the query parameter, and their concatenation each name the correct source; the same through `Sprintf` and `ToUpper` |

Other checks: `TestQuoteThenNumberIsClean` (`Sprintf("%q|%d")`: the digits have no range); the alias test of `url` (equal data pointer, equal ranges); drift hashes, escape check, allocation test, sentinel witness `url_unescape_ranges`.

## 6. Checks before each push

- `gofmt -l .` prints nothing; the `golangci-lint` commands of `CONTRIBUTING.md` (v2.15.0) pass.
- `go tool orchestrion go test -shuffle=on ./...` and `scripts/otelc-test.sh -shuffle=on` pass in the root module.
- `go -C _integration/otelc tool orchestrion go test -shuffle=on . ./internal/...` passes, and the same with otelc.
- The sentinel passes with both tools.
- CI: each job passes on go1.26 and go1.27 with both tools. The gotip jobs are a signal only.

## 7. Known limits that this work adds to the documentation

`fmt.Append*`; `%v` and `%d` of a `[]byte`; `strings.Replacer`; `strings.Title` and `bytes.Title`; `WriteByte` and `WriteRune` (a value, not memory); a writer of the application that copies with the built-in `copy`; unsupported Go minors (the wrappers are off).
