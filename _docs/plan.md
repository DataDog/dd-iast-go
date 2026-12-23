# Plan: document taint tracking and delete the working documents of the stack

## Outcome, decision to make, main risk

- **Outcome:** 1 documentation PR on top of the stack. A user can find how to turn taint tracking on and off, what it supports, and what it does not detect. The working documents of the stack do not go to `main`.
- **Decision for the reviewer of this plan:** `plan approved`, or `changes requested` with the changes.
- **Main risk:** a sentence in the documentation that is not true for the code. Each sentence about a limit comes from a written input (below), and the author checks it against the code at the head of the PR.
- **Size:** about 250 new lines of Markdown, and 3 deleted files (about 4 800 lines). No Go code changes.

## Choices, with their reasons

1. **The limits go into 1 new file, `_docs/known-limits.md`.** `README.md` links it. Reason: about 80 limits are too many for the README, and 1 file is easy to link from a support answer.
2. **The 2 lists of limits that `README.md` already has (SQL sanitizers, JSON request bodies) stay where they are.** The new file links them and does not repeat them. Reason: these texts are already reviewed, and 1 fact in 2 places goes out of date.
3. **The row of `DD_IAST_DB_ROWS_TO_TAINT` stays in the table**, with the text "Not implemented: database rows are not a taint source, and this variable has no effect." Reason: the other Datadog tracers have this variable, so a user looks for it.
4. **`_docs/plans/taint-tracking-basic-api.md` is deleted too**, though it is on `main` already and the stack did not add it. Reason: the code of that plan is delivered, and the repository rule says that a plan is deleted when its feature is delivered.
5. **The benchmark report is linked, not summarized.** Reason: numbers in 2 places go out of date.
6. **The full checklist of limits is in the hand-back comment of the author, not in the PR description.** The PR description gives the number of limits for each heading of the new file. Reason: the checklist has about 75 lines and names internal items; a PR description is short and self-contained.

## Steps

### Step 1: check 1 open question before writing

Build a small application with otelc from a Go module outside this repository (a new directory with its own `go.mod`, 1 `main.go` with an HTTP handler, this module as a dependency with a `replace` to the checkout).

- The build passes: nothing to write.
- The build fails: the failure is the first line of the heading "Build tools" of the new file, with the error text, and the author reports it at hand-back. This PR does not fix it.

Reason: a review of a lower PR found that the otelc rule of `internal/taint/heapranges` makes the application import an `internal` package. Nobody checked it after.

### Step 2: `README.md`

Change the section "Taint Tracking" so that it has these parts, in this order:

1. The short description that exists now.
2. **Turn it on and off:** `DD_IAST_TAINT_TRACKING_ENABLED=true` and `DD_IAST_ENABLED=true`, read at process start; to turn it off, start the process again with `false`; `DD_IAST_TAINT_MEMORY_LIMIT=0` also turns it off. The woven code stays in the binary when it is off.
3. **What is supported:** a table with the Go versions (1.26 and 1.27; older versions and gotip are not supported), the platforms (linux and darwin, amd64 and arm64; off on the others, and with `-asan` or `-msan`), and the 2 build tools. Then 3 short lists: sources (`net/http` request data, chi route parameters), propagation (the runtime operations, `fmt`, `strings`, `bytes`, `strconv`, `net/url`, `bufio` and readers, `encoding/json`, multipart forms), sinks (`database/sql`, `os/exec`). The author takes each list from the rule files, not from this plan.
4. "SQL Sanitizers" and "JSON Request Bodies": no change, except 1 sentence. "All builds with Go 1.26" becomes true for the default builds only: a Go 1.26 build with `GOEXPERIMENT=jsonv2` has the JSON hooks off.
5. **Known limits and cost:** 2 links, to `_docs/known-limits.md` and to `_docs/benchmarks/taint-tracking-v0.md`.

In "Runtime Configuration": check each row against the configuration code (type, default, range, effect). Correct a row that is wrong. Apply choice 3.

In "Vulnerability Types": SQL injection and command injection are already marked as implemented. No change.

### Step 3: `_docs/known-limits.md`

Headings, in this order. Each limit is 1 to 3 lines: what the user sees, then when it occurs.

1. **Missed detections: copies that have no hook**
2. **Missed detections: JSON and readers** (links the README section and the JSON coverage matrix)
3. **Limits of the evidence and of the source of a finding**
4. **Taint memory and load**
5. **Requests, goroutines and sampling**
6. **Known false positives**
7. **Not supported in this version**
8. **Platforms, Go versions and build tools**
9. **Telemetry**
10. **Cost** (1 paragraph and the link to the benchmark report)

The first lines of the file say: a limit is a missed detection unless the line says "false positive"; no known limit reports data of another request.

Inputs. Each item gets 1 line in the file, or is merged with an equal item:

- **A. The section "Known limits and coverage gaps" of `_docs/design/taint-tracking-v0.md`:** its 5 groups, 48 items. Read it before the file is deleted.
- **B. The limits that the work on the stack found** (list below, 27 items).
- **C. `_docs/json-coverage-matrix.md`:** 1 line for each group of "safe miss" cells, with the link.

When the code at the head differs from an input, the code wins: the line says what the code does, and the checklist says "changed" with the file and line.

List B (plain words; the author finds the code with the search terms):

| # | Limit | Heading |
|---|---|---|
| 1 | A buffer below 16 bytes can share an allocator block with a different object, and then lose its source (seen with a goroutine with no request, and with a second open request) | 1 |
| 2 | `fmt.Append`, `Appendf`, `Appendln` have no hook | 1 |
| 3 | A `fmt` buffer or a `strings.Builder` buffer that grows while it has taint uses the 64 KiB area of the request; `%q` of a tainted value too | 1 |
| 4 | `bytes.Buffer`: `WriteByte` and `WriteRune` have no hook; `Reset` and `Truncate` can remove the taint of an array that a different request still uses | 1 |
| 5 | A direct `bufio` read into a destination that already has taint: the rest of the old range loses its source | 2 |
| 6 | JSON v2: a value that crosses the 64-byte limit of the decoder buffer can give a finding that marks only the end of the value | 2 |
| 7 | A reader, or a `Decode` call, whose goroutine changes its request during the call: missed | 2 |
| 8 | A request value with more than about 36 tainted parts: the parts after them have no source | 3 |
| 9 | Command evidence: a tainted `Args[0]` shows as 1 more word at the end of the command | 3 |
| 10 | Redaction: the sensitive check reads the stored (truncated) value; and when 1 byte of a source is sensitive, all bytes of that source are hidden | 3 |
| 11 | chi `URLParam` method in a goroutine that the handler started: the source is the path, not the path parameter | 3 |
| 12 | Lost taint memory stays lost until the process starts again; with the rate of tainted requests that 1 process sustains (from the benchmark report) and the telemetry values that show it | 4 |
| 13 | When no record is free for a label, the whole memory block of objects of that size stops giving findings | 4 |
| 14 | About the first 11 sampled requests of a process, when they come in the first 10 ms: missed | 4 |
| 15 | A burst of label writes faster than the record worker (10 ms period): labels dropped | 4 |
| 16 | The hooks call the `Value` method of the context of the application; a panic in it reaches the caller of `taint.TaintString` and `taint.TaintBytes` | 5 |
| 17 | A build with no dd-trace-go HTTP server wrapper gives no taint and no log line | 5 |
| 18 | With otelc, each goroutine is 64 bytes larger, also when taint tracking is off | 8 |
| 19 | A woven build no longer inlines some small standard library functions (examples: `url.Values.Get`, `(*Request).PathValue`, the `Read` methods of `bytes.Reader` and `strings.Reader`); `io.ReadAll` of a clean reader is slower | 10 |
| 20 | `instrumented.sink` counts the sink hooks also when taint tracking is off | 9 |
| 21 | `instrumented.propagation` counts the hooks of a package from its declaration, not each installed function | 9 |
| 22 | `executed.source` can be 1 too high or too low in 3 rare cases (chi function with no route context in a goroutine with no request; 4 failed attempts in a row; a body that was never read) | 9 |
| 23 | A `Sprintf` with a tainted operand costs about 1.0 to 1.8 µs when taint tracking is on | 10 |
| 24 | The result of step 1, if the build fails | 8 |
| 25 | A range table stays on a memory span after its last label is removed (4 KiB for each size class, 1 time for each process) | 4 |
| 26 | `strings.Builder` methods on a nil receiver: the panic of Go occurs before the hook counts the call | 9 |
| 27 | `AppendQuote` of a text above 64 KiB: at most 3 bytes after the result get the unknown source | 3 |

The other deferred findings of the stack are about tests, comments, CI time and internal names. They are not in the file. Reason: they change nothing for a user.

### Step 4: delete the working documents

Delete `_docs/design/taint-tracking-v0.md`, `_docs/plans/heap-taint-ranges.md` and `_docs/plans/taint-tracking-basic-api.md`, in a commit of their own (so that the diff of the documentation stays readable). Delete `_docs/plan.md` (this file) before the PR leaves draft.

### Step 5: PR

Title `docs: document taint tracking v0 and delete its stack contract`. Base: the branch of the benchmark report PR. Link the PR into the stack above it. The description says in plain words what the README has, how many limits each heading of the new file has, which files are deleted and why, and the sentence "No code in this PR is copied from PR #39, #52 or #58." (this PR has no code, so no similarity scan runs).

## Checks: 1 for each acceptance criterion

| What must be true | Check |
|---|---|
| The README has the table of environment variables (type, default, range, effect), the on and off instructions, the Go versions and platforms, and SQLi and CMDi as implemented | The reviewer ticks the 5 items. For each row of the table, the author gives the file and line of the configuration code. |
| Every known limit is in the user documentation | The checklist of the author: 1 line for each item of inputs A, B and C (about 80 lines), with the heading of the new file that has it, or "merged with line N", or "changed" with the file and line. The reviewer takes 15 lines at random and reads the code. |
| `DD_IAST_DB_ROWS_TO_TAINT` is documented as not implemented | `grep -n 'DD_IAST_DB_ROWS_TO_TAINT' README.md` shows "Not implemented". |
| The working documents are deleted | `test ! -e _docs/design/taint-tracking-v0.md && test ! -e _docs/plans/heap-taint-ranges.md && test ! -e _docs/plans/taint-tracking-basic-api.md && test ! -e _docs/plan.md` on the head. |
| Nothing refers to a deleted file | `grep -rnI '_docs/design\|heap-taint-ranges\|taint-tracking-basic-api\|_docs/plan\.md' --exclude-dir=.git .` prints nothing. |
| No private identifier in the user documentation | `grep -nE 'AC-[A-Z]|\bS[0-9]{1,2}[a-d]?\b|\bX1\b|[Dd]ecision [0-9]|[Ss]ection [0-9]|#51\b' README.md _docs/known-limits.md` prints nothing. |
| Every relative link works | For each `](path)` of `README.md` and `_docs/known-limits.md`: the file exists, and the anchor exists when the link has one. The author gives the command and its output. |
| The generated JSON matrix is not changed | `git diff --stat <base>..HEAD -- _docs/json-coverage-matrix.md` prints nothing, and `go -C _integration/otelc test ./internal/jsonmatrix` passes. |
| Taint tracking stays off by default, and the other detections still pass | No Go file changes (`git diff --name-only <base>..HEAD` shows only `.md` files), and the required CI checks pass on the head. |

## Not in this PR

- A fix for a limit. This PR documents; it does not change the product.
- The merge of the stack, and the merge of the system-tests PR after it. They need the approval of every PR of the stack.
