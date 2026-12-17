# Plan: count every dropped label in the taint store

## Summary

- **Outcome:** the change of `_docs/design.md`, in 1 pull request on top of the stack: 2 shared count functions, 1 shared enter function for the write paths, and a new test scenario.
- **Size:** about 60 changed lines in `internal/taint/heapranges/runtime_inject.go`, 1 name change in 4 Go files, the generated `orchestrion.yml`, and about 200 lines of tests.
- **Main risk:** the 3 new functions add a call level in `nosplit` code. The existing code generation tests check the stack frames and the `nosplit` call chains; step 5 runs them.
- **No open choice.** The design decisions are closed.

## Steps

All paths are in `internal/taint/heapranges/`.

1. **Rename the test knob** (no change of behavior). `ddiastKnobMarkNoEntry`, `ddiastMarkNoEntry`, `ddiastTestMarkNoEntry` and `testMarkNoEntry` get `WriteNoEntry` in place of `MarkNoEntry`, in `runtime_inject.go`, `heapranges_inject.go`, `internal/knobs/knobs.go`, the knob name list of `heaprangestest/codegen_test.go`, and `heaprangestest/internal/initprog/mark.go` (the name only; no assertion changes).
2. **Add the 3 functions** to `runtime_inject.go`, with the text of the design: `ddiastCountDrop(processor)`, `ddiastPoisonNoProcessor(span, index, knobs)` and `ddiastEnterWriter(knobs)`. Each one is `//go:nosplit`. Each one has a comment that says when it runs and why its counter is, or is not, atomic.
3. **Use them in the write paths:**
   - `ddiastEnterWriter(knobs)` replaces `ddiastEnter()` in `ddiastSet`, `ddiastClear`, `ddiastMark`, `ddiastCopy`, `ddiastApplySlow`, `ddiastMapSlow` and the 2 calls of `ddiastMapRunes`. The inline knob test of `ddiastMark` goes away. The read paths keep `ddiastEnter()`.
   - `ddiastPoisonNoProcessor` replaces the poison call in each branch `if mp == nil` of these 7 functions (8 branches). `Set`, `Clear` and `Mark` keep their test `the object has a record` before the call.
   - `ddiastCountDrop(processor)` is the first statement of each branch `if !ok` after `ddiastBuildWriteChain`: `ddiastSet`, `ddiastMark`, `ddiastClear`, `ddiastCopy`, `ddiastApplySlow`, `ddiastMapPublish`. The inline counts of `Set` and `Mark` go away, with the `else` of `Set` that cannot run.
   - The comment of `DroppedWrites` in `rangelog.go` gets the text of the design.
4. **Generate** `orchestrion.yml` again: `go generate ./internal/taint/heapranges`.
5. **Add the tests** (see the table below):
   - `heaprangestest/internal/initprog/drops.go`: a function `exerciseDrops(scenario string) bool`, with the scenarios `records`, `no-processor`, `unlabeled`, `other-causes` and `off`. `main.go` gets the argument `drops` and the result field `drops_valid`, as for `mark`.
   - `heaprangestest/drops_test.go`: 1 test function for each scenario, with the skips of `testMarkScenario`.
   - `heaprangestest/codegen_test.go`: 1 new test that reads `runtime_inject.go` and fails if `ddiastNoPDrop` or a `.dropped` counter is written outside `ddiastCountDrop` and `ddiastPoisonNoProcessor`.
6. **Finish the pull request:** delete `_docs/design.md` and `_docs/plan.md`, write the final description, link the pull request into the stack on top of the multipart pull request, and take it out of draft.

Commits: 1 for step 1 (`test(taint): let the no-processor test knob apply to every write path`), 1 for steps 2 to 5 (`fix(taint): count every dropped label in the taint store`), 1 for the deletion of the 2 documents.

## How the scenarios make each case

- **A labeled object:** `heapranges.Set(p, 8, origin, heapranges.Immutable)` on a heap object, as the `Mark` scenarios do.
- **No free range record:** the loop `for knobs.MakeRecord(0, 1, 0) != 0 {}` after the object has its label, as the `Mark` failure scenario does. The collector is stopped and the slab worker has a fixed size, so no new record arrives.
- **No processor:** `knobs.WriteNoEntry(1)` before the operation and `knobs.WriteNoEntry(0)` after it.
- **An operation that must write at least 1 range:**
  - `Clear`: clear the 2 middle bytes of a label of 8 bytes (2 ranges stay).
  - `Copy`: copy a labeled source of 8 bytes onto a labeled destination.
  - `ApplyRanges`: apply a range log that has 1 range onto a labeled destination.
  - `Map`: map a labeled source onto a labeled destination, with 1 segment.
- **The count:** `heapranges.DroppedWrites()` before and after each operation. The scenario also asserts that the object is poisoned (the entry is the poison value, as `poisoned()` does in `mark.go`).

## Acceptance criteria and their checks

| # | Criterion | Check |
|---|---|---|
| 1 | `Clear`, `Copy`, `ApplyRanges`, `Map`: no free range record gives +1 | `TestDropsCountNoFreeRecord` (scenario `records`): 4 rows, each one asserts the poison state and a change of exactly 1 |
| 2 | `Set`, `Clear`, `Copy`, `ApplyRanges`, `Map`: no processor on a labeled object gives +1 | `TestDropsCountNoProcessor` (scenario `no-processor`): 5 rows, same assertions |
| 3 | No processor on a destination with no label gives 0 | `TestDropsSkipUnlabeledObjects` (scenario `unlabeled`): `Copy`, `ApplyRanges`, `Map`, and `string(runes)` of a labeled rune source on the heap |
| 4 | The 2 counters are written only in the shared functions | `TestDropCountersHaveOneWriter` in `codegen_test.go` |
| 5 | The counts of `Set` and `Mark` do not change | `TestMarkFailurePoisons`, the `Set` tests, and the `budget` case of the telemetry counter test in `internal/taint/owner/ownertest`, all with no change of assertion |
| 6 | Feature off: no count, no allocation | `TestDropsDoNothingWhenOff` (scenario `off`: gate closed, 5 operations, change of 0), plus the existing "feature off" tests and CI jobs |
| 7 | The 2 other failure causes count 0 | `TestDropsIgnoreOtherCauses` (scenario `other-causes`): `Copy` with `knobs.CopyFailures(4)`, and `Copy` onto an object that has 64 ranges, each with a change of 0; plus `TestMarkFailurePoisons` |
| 8 | `orchestrion.yml` is current | `go generate ./internal/taint/heapranges`, then the working copy has no difference |

## Commands that must pass before the hand-off

Run on Go 1.27 (CI also runs Go 1.26 and gotip):

1. `gofmt -l .` prints nothing, and `golangci-lint run` reports 0 issues.
2. `go tool orchestrion go test -shuffle=on ./...`
3. `scripts/otelc-test.sh -shuffle=on`
4. `go tool orchestrion go test -count=1 -run '^(TestCompileTimeLayoutChecks|TestLoweringFramesAndEscapes|TestHookPauseReachability)$' ./internal/taint/heapranges/heaprangestest` (stack frames and `nosplit` chains).
5. `go tool orchestrion go test -race -count=1 -run 'Drops|Mark' ./internal/taint/heapranges/heaprangestest`
6. `go generate ./internal/taint/heapranges`, then no difference.

## If a check fails

- **A `nosplit` stack limit fails because of `ddiastEnterWriter` or `ddiastPoisonNoProcessor`:** put the 4 lines of the function inline at each call site, and keep the 2 count functions shared. This keeps the design decision "the count is in shared code".
- **A scenario cannot make a case** (for example a labeled destination for `ApplyRanges`): stop and report it. Do not weaken an assertion.
