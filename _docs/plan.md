# Plan: send the `executed.tainted` and `request.tainted` telemetry metrics

## Summary

- **Result:** 1 PR that makes the 2 metrics real, as `_docs/design.md` defines them. The choices of that document are closed.
- **Size:** 7 steps. About 150 lines of product code and about 350 lines of tests. 2 generated rule files change.
- **Main risk:** step 1 changes code that is woven into the Go runtime. The new code is 1 small function with no allocation and no lock, called after a successful publish.
- **Order:** each step is 1 commit that builds and passes its tests. Steps 1 to 4 are the fix; steps 5 and 6 are the end-to-end checks; step 7 prepares the PR.

## Start

- **Branch:** `romain.marcadier/taint-value-metrics` (the draft PR that holds this file).
- **Base:** the head of the PR below in the stack. When the PR that makes an otelc application outside this module build is pushed, rebase onto its head (`jj rebase`), then link the PR into the stack.
- **Tools:** `jj` only. Commits are signed on push.
- **Clean-room:** no code is copied from the proof-of-concept PRs. The PR description says so.

## Steps

### Step 1: count the first taint of an object, in the runtime code

File: `internal/taint/heapranges/runtime_inject.go`.

1. Add `ddiastOwnerTainted`: an array of 64 cells, 1 for each request owner slot. Each cell has 1 `Uint64` counter with padding to 128 bytes, as `ddiastExecuted` has. Add the 2 size checks that the other padded types have.
2. Add `ddiastCountFirstTaint(old, next uint32, owner uint64)`, with `//go:nosplit`:
   - Return if `ddiastRecordEntry(old)` is true (the object already had ranges) or if `ddiastRecordEntry(next)` is false (the object has no range now).
   - Take the slot and the generation from the 46 low bits of `owner`. Return if `owner` is 0 or if `ddiastOwnerLive(slot, generation)` is false.
   - Add 1 to `ddiastOwnerTainted[slot]`.
3. Call it immediately after a successful `ddiastPublishEntry` in the 4 functions that can add ranges:
   - `ddiastSet`: the owner is `origin & (1<<46 - 1)`. If that is 0, the owner is `ddiastGoroutineOwner()`.
   - `ddiastCopy`, `ddiastApplySlow`, `ddiastMapPublish`: the owner is the parameter `self`.
   - No call in the clear function and in the mark function.
4. Add `ddiastTakeOwnerTainted(slot uint32) uint64`: return `Swap(0)` of the cell, or 0 for a slot that is out of range. Link it as `heapranges.wovenTakeOwnerTainted`.
5. In `ddiastStartOwner`, after the successful compare-and-swap, store 0 in the cell of the slot. A late write of the last request of the slot cannot then be counted for the new request.

File: `internal/taint/heapranges/heapranges_inject.go` and `rangelog.go` (same pattern as `wovenExecutedLowerings`):

6. Declare `wovenTakeOwnerTainted`, set `runtimeTakeOwnerTainted`, and add the exported function `TakeOwnerTainted(slot uint32) uint64`, which returns 0 when the runtime is not woven.

Generated files:

7. Run `go generate ./internal/taint/heapranges/...`. Commit the new `orchestrion.yml` and `otelc.yml`.

Tests (new file `internal/taint/heapranges/heaprangestest/tainted_count_test.go`, same model as `executed_test.go`):

| Test case | Expected count for the owner |
|---|---|
| `SetLabel` on a clean object | 1 |
| A second `SetLabel` on the same object | still 1 |
| `Copy` of a tainted source to a clean object | +1 |
| `Copy` of a clean source to a clean object | +0 |
| A second `Copy` of taint to an object that has taint | +0 |
| `Clear`, then `Mark`, on an object that has taint | +0 |
| `SetLabel` with origin 0 in a goroutine that has the owner | +1 |
| A write through the range log (`ApplyRanges`) and through `Map` to a clean object | +1 each |
| `SetLabel` and `Copy` for an owner that ended | 0 |
| `TakeOwnerTainted` | returns the count, and the next call returns 0 |
| `StartOwner` on a slot whose cell is not 0 | the cell is 0 after the start |

### Step 2: give the count of a request to the process counters

File: `internal/taint/owner/backend.go`: add the field `tainted func(uint32) uint64` to `rangeBackend`; the production value is `heapranges.TakeOwnerTainted`.

File: `internal/instrumentation/telemetry/telemetry.go`: add `RequestTainted atomic.Uint64` ("number of values that got taint in the requests that ended since the last heartbeat"). Correct the comment of `ExecutedTainted` to say the same event.

File: `internal/taint/owner/slots.go`, function `clean`: after `t.backend.end(index, generation)`, if `t.backend.tainted` is not nil, take the count. If it is more than 0, add it to `telemetry.RequestTainted` and to `telemetry.ExecutedTainted`.

Tests (`internal/taint/owner`, with the fake backend that the package tests already use):

- A slot whose backend returns 5 adds 5 to each of the 2 counters when it is cleaned, 1 time only.
- A slot whose backend returns 0 adds nothing.
- The backend `end` is called before `tainted`.

### Step 3: send the 2 metrics from the heartbeat

File: `internal/instrumentation/heartbeat/heartbeat.go`, function `Report`:

- Before the check of `DEBUG` verbosity, at `INFORMATION` verbosity and above: `if cnt := telemetry.RequestTainted.Swap(0); cnt != 0 { count("request.tainted", nil, float64(cnt)) }`.
- Move the 3 lines that send `executed.tainted` after the check of `DEBUG` verbosity.

Tests (`heartbeat_test.go`; the existing cases that use `ExecutedTainted` change with it):

| Verbosity | Counters | Sent |
|---|---|---|
| `INFORMATION` | both 6 | `request.tainted` = 6 only; `ExecutedTainted` is still 6 |
| `DEBUG` | both 6 | both metrics = 6; both counters are 0 after |
| `DEBUG` | both 0 | none of the 2 |
| `MANDATORY` and `OFF` | both 6 | none of the 2 |

Note for `MANDATORY`: `Report` returns early only at `OFF`. Thus put the `request.tainted` lines behind the check `config.TelemetryVerbosity >= config.LogLevelInformation`. The verbosity of the other metrics does not change in this PR.

### Step 4: remove the dead count of the root span annotation

File: `internal/spans/annotation.go`: remove the field `RequestTainted` and the function `submitTelemetry`. File: `internal/spans/orchestrion.go`: remove `defer a.submitTelemetry()`. Remove the imports that are then not used.

Check: `grep -rn 'RequestTainted\|submitTelemetry' internal/spans` prints nothing, and the tests of `internal/spans` pass.

### Step 5: end-to-end test with both tools

New file `_integration/otelc/tainted_metrics_test.go`. The CI job "Integration Tests" runs this module with Orchestrion and with otelc.

- **Control request:** a handler that reads the query value `q` and does nothing with it.
- **Test request:** the same request; the handler makes 3 new strings from `q` by concatenation, and stores each one in a package variable. Each string is longer than 32 bytes and escapes to the heap, so that the runtime does not build it on the stack.
- **Measure:** for each request, set `telemetry.RequestTainted` to 0, send the request, wait until the request owner is cleaned (same wait as the existing owner tests), read the counter.
- **Assertions:**
  1. The control value is 1 or more (the request values get labels when the request starts).
  2. The test value is the control value + 3.
  3. `telemetry.ExecutedTainted` grows by the same value as `telemetry.RequestTainted`.
- **Request that is not analyzed:** same setup as `TestSampledOutRequestsUseNoSlot`. The 2 counters stay at 0.
- The test restores the 2 counters at its end, and does not run in parallel with other tests.

### Step 6: nothing when off

- In `_integration/otelc/switch_test.go`, in `TestOffByDefault` and in `TestKillSwitch`: after the requests, assert that `telemetry.RequestTainted` and `telemetry.ExecutedTainted` are 0.
- Run `TestNoExtraAllocationsWhenOff` (`internal/taint/propagation/propagationtest`). It must pass with no change.

### Step 7: prepare the PR

1. Delete `_docs/design.md` and `_docs/plan.md` in 1 commit.
2. Write the PR description: WHY, then WHAT; the definition of the counted event in plain words; what each test proves; the cost when taint tracking is on (1 read and 1 atomic add for each object that gets its first taint; the benchmark report is not run again); the clean-room sentence.
3. Mark the PR as ready for review.

## Acceptance criteria and checks

| What must be true | Check | Step |
|---|---|---|
| A source label on a clean object counts 1; a second label counts 0 | `tainted_count_test.go`, cases 1, 2 and 7 | 1 |
| A copy of taint to a clean object counts 1; a clean copy, a clear and a mark count 0 | `tainted_count_test.go`, cases 3 to 6 and 8 | 1 |
| A write for an owner that ended counts 0; the take function sets the counter to 0 | `tainted_count_test.go`, cases 9 to 11 | 1 |
| The count of a request goes to the 2 process counters when its owner is cleaned | Unit tests of `internal/taint/owner` | 2 |
| `request.tainted` is sent at `INFORMATION` and `DEBUG`; `executed.tainted` at `DEBUG` only; 0 is not sent; nothing at `OFF` | Table test of `heartbeat_test.go` | 3 |
| A request that makes 3 more tainted values gives a sum that is 3 more than the control | `tainted_metrics_test.go`, CI job "Integration Tests", Orchestrion and otelc | 5 |
| A request that is not analyzed adds 0 | `tainted_metrics_test.go`, both tools | 5 |
| With taint tracking off, the 2 counters stay at 0 and no allocation is added | `TestOffByDefault`, `TestKillSwitch`, `TestNoExtraAllocationsWhenOff` | 6 |
| The generated rule files are up to date | CI job `generated-template` (`go generate ./internal/taint/heapranges/...`, then `git diff --exit-code`) | 1 |
| The runtime code is correct on each supported Go version | CI jobs "Unit Tests" (Orchestrion and otelc, `oldstable` and `stable`), `runtime-experiments`, `codegen-check` | 1 |
| No working document and no private identifier in the PR | `gh pr diff --name-only` has no `_docs/design.md` and no `_docs/plan.md` | 7 |

## Local commands before the push

```
go generate ./internal/taint/heapranges/... && git diff --exit-code -- internal/taint/heapranges
go tool orchestrion go test -count=1 ./internal/taint/... ./internal/instrumentation/... ./internal/spans/...
scripts/otelc-test.sh -count=1
cd _integration/otelc && go tool orchestrion go test -count=1 ./... && go tool otelc go test -count=1 ./...
go tool golangci-lint run ./... && go tool checklocks ./...
```

If a tool is not available with `go tool`, use the command of the CI job of the same name in `.github/workflows/ci.yml`.

## Rules for the Builder

- If a step shows that a choice of `_docs/design.md` is wrong (for example, a write function has no owner value at the publish point), stop and report it. Do not select a different definition.
- If the end-to-end count is not stable (the test value is not always the control value + 3), find the cause before the push. A test that passes only on a second run is a defect.
- Report the added work on the request path in the PR description, as written in step 7.
- A red check that a commit of a lower PR causes is reported as a follow-up, and is not fixed in this PR.

## Not in this PR

- The text about these 2 metrics in the known-limits document of the documentation PR. It is corrected in that PR, after this one is pushed.
- A span tag for `request.tainted`.
- A new run of the benchmark report.
