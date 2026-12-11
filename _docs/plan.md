# Plan: count each execution of a source in the `executed.source` metric

## Outcome

1 PR on top of the chi PR (branch `romain.marcadier/executed-source-count`, base `romain.marcadier/chi-route-parameters`). It applies the approved design in `_docs/design.md` with no change to its decisions.

- **Decision asked:** approve this plan (yes, or corrections).
- **Main risk:** step 2 changes the order of the checks in `owner.Relabel`, which runs for each accessor call. The steps keep each `taint.dropped` counter as it is today, and criterion 7 checks it.
- **Size:** about 80 production lines in 7 files, in 3 commits. The tests are about 250 lines.

## Steps

Each step is 1 signed commit. Each commit builds and passes the tests of the packages that it changes.

### Step 1: body and request-start counts (`internal/taint/owner`)

Commit title: `fix(iast): count the body and the request data once for each request`

1. `slots.go`: add the field `bodyCounted atomic.Bool` to `slot`. `clean` stores `false` in it.
2. `body.go`, `labelBodyInSlot`: after the pin succeeds and before `TryLock`, add 1 to `telemetry.ExecutedSource` for the body origin if `bodyCounted.CompareAndSwap(false, true)` succeeds. Remove the `ExecutedSource.Add` call from `bodyLabel`.
3. `request.go`, `labelRequest`: add 1 for each of these origins when the condition is true. The result of `labelValue` and `addSource` is not used.
   - URI: `r.RequestURI != ""`.
   - Path: `r.URL != nil` and `Path` or `RawPath` is not empty.
   - Query string: `r.URL != nil` and `RawQuery != ""`.
   - Header: 1 header value or more is not empty. The check is made before the limit of 64 values and before the size limits.
4. `records.go`, `addSourceLocked`: remove the `ExecutedSource.Add` call.

After this step, the accessors and the manual functions add 0. Step 2 restores them in the same PR.

### Step 2: accessor and manual source counts

Commit title: `fix(iast): count each execution of a source in the executed source metric`

1. `slots.go`: split `pin` into a function that returns the slot or the reason of the failure, with no telemetry, and `pin`, which calls it and adds to the `taint.dropped` counter as today. All existing callers keep `pin`.
2. `api.go` and `relabel.go`, `Relabel`. New order:
   1. Return if taint tracking is off or the table is nil (as today).
   2. Start the `heapranges.Recover` guard (as today).
   3. `owner := fromContext(ctx)`, then the quiet pin.
   4. If there is no owner or the pin failed: if the value is valid (`p != nil`, 2 bytes to 64 KiB) and `mayHaveTaint` is true, add to the same `taint.dropped` counter as today. Return.
   5. Add 1 to `ExecutedSource` for the origin `to`.
   6. If the value is not valid or `mayHaveTaint` is false, unpin and return.
   7. Do the relabel with the pinned slot. `relabel` takes the slot as an argument and no longer pins.
3. `api.go`, `AddSource`: the same order. Owner and quiet pin first; a failure adds to `taint.dropped` only when the value is valid (as today); then add 1; then return `false` for a value that is not valid; then call `t.addSource` as today.
4. `internal/taint/sources/accessors.go`, `relabel`: remove the return for a value shorter than 2 bytes.
5. `taint/taint.go`, `TaintBytes`: keep the `heapranges.Enabled` check. Remove the size check before the call. Convert the bytes to a string only when the size is valid, else pass `""`.

### Step 3: tests

Commit title: `test(iast): check the executed source counts for each kind of source`

The tests can also go in the commit of the step that they check, if each commit stays green. The list is in "Criteria and checks".

### Step 4: leave draft

1. Delete `_docs/design.md` and `_docs/plan.md` in 1 commit (`chore: remove the proposal files`).
2. Write the PR description (why first, then what; plain words; no identifier of this plan).
3. Link the PR into the stack rooted at #92, on top of #128. Mark the PR as ready.

## Criteria and checks

"Unit" tests use the fake backend or the woven test packages of `internal/taint/owner` (`request_test.go`, `ownertest`). "End-to-end" tests are in `_integration/otelc`, and CI runs them with Orchestrion and with otelc.

| # | Criterion of the design | Concrete check |
|---|---|---|
| 1 | 2 reads of the same value add 2 | End-to-end. `chi_test.go`, `TestChiRouteParameterSource`: the expected count for 2 reads changes from 1 to 2, for the 5 accessor cases. New test in `sources_test.go`: 1 request reads 2 times each of `FormValue`, `URL.Query().Get`, `Cookie` and `PathValue`; the counters of the parameter, cookie and path parameter origins rise by 4, 2 and 2. |
| 2 | The count does not depend on the labelling | Unit, table test with 1 case for each of: value of 1 byte, empty value, value with no label, record table full (256 records made first), owner busy (the slot lock is held). Each case calls `Relabel` 1 time and expects +1. The same cases for `owner.AddSource`. In `taint/`: `TaintString` and `TaintBytes` with a 1-byte value in a woven test expect +1, and an unknown origin expects 0. |
| 3 | Body: 1 for each request | Unit. 3 `Read` calls add 1. Record table full, then a read: 1. Slot lock held during the first read: 1. `Read` of 0 bytes: 0. End the owner, start a new one in the same slot, read: 1 more. End-to-end: the body case of the new test in `sources_test.go` reads a body of 64 KiB with a buffer of 512 bytes and expects 1. |
| 4 | Request start: 1 for each origin | Unit. `telemetry_counters_test.go`: the expected header count changes from `headerValues` to 1. New case: a request with 70 header values, a path and a query string expects 1 for each of the 4 origins. New case: no query string expects 0 for the query origin. The 2 `hostile_test.go` files: the expected header count changes from 64 to 1; their other checks do not change. |
| 5 | No owner, ended owner, taint tracking off: 0 | Unit: `Relabel` and `AddSource` with a context that has no owner, and with the owner of a request that ended, expect 0 for all origins. Unit: `LabelBody` after the owner ended expects 0. End-to-end: the "off" modes of `chi_test.go` and `switch_test.go` keep their check that all `ExecutedSource` counters are 0. |
| 6 | The heartbeat sends the new values | Unit: the heartbeat part of `telemetry_counters_test.go` expects `executed.source` with `source_type:<origin>` and the new values. |
| 7 | No other metric changes | The expected values of `taint.dropped` and `instrumented.source` in the existing tests are not edited, and the tests pass. New unit case: an accessor call on a value with no label, for an ended owner and for no owner, adds 0 to every `taint.dropped` counter (as today). |
| 8 | No effect when off | `TestOffByDefault`, `TestKillSwitch` and the allocation test of `internal/taint/owner/records_test.go` pass with no edit. |

**Fail-first proof:** for the criteria 1 to 5, the Builder runs the new or changed test against the base commit `f7e5e4ef` 1 time and reports the failure message.

## Commands that must pass before the PR leaves draft

Run with go1.26.x and go1.27.x where the table says "both".

| Check | Command |
|---|---|
| Unit tests, Orchestrion, both | `go tool orchestrion go test -shuffle=on ./internal/taint/... ./internal/instrumentation/... ./instrumentation/... ./taint/...` |
| Unit tests, otelc, both | `scripts/otelc-test.sh -timeout=30m -shuffle=on` |
| End-to-end, both tools, both | In `_integration/otelc`: `go tool orchestrion go test -shuffle=on ./...` and `go tool otelc go test -shuffle=on ./...` |
| Race, 1 Go version | The 2 unit commands with `-race`, for `./internal/taint/owner/...` |
| Static checks | `gofmt -l .` prints nothing; `go build ./...`; `go tool checklocks ./...`; `golangci-lint run` in the root module and in `_integration/otelc` |
| Identifier scan | No design or plan identifier and no issue key in the diff, the commit messages and the PR description |
| Tool files not changed | `jj diff --stat --from f7e5e4ef instrumentation/` shows 0 files changed |

CI runs the full matrix after the push. The readiness check uses the CI result.

## Out of scope

- `instrumented.source`, the sink metrics and the propagation metrics.
- The code that the tools add to `net/http`, `net/url` and chi.
- The known-limits document: the 3 limits of the design go there in the docs PR at the top of the stack.

## If something does not fit

- If a step shows that a design decision cannot be built as written, the Builder stops and reports it. The leader then decides if the issue goes back to design.
- If a red check comes from a commit of a lower PR, the Builder reports it under `Follow-up:` and does not fix it here.
