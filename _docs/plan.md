# Plan: count the runtime and io.ReadAll propagation hooks in the propagation metrics

This plan implements `_docs/design.md`. It is 1 pull request with 4 commits. Each commit builds and passes its tests.

## Steps

### Commit 1: the runtime count (`internal/taint/heapranges`)

1. `runtime_inject.go`:
   - Add the flag `ddiastCountExecuted` (`ddheapatomic.Uint32`) and the padded counter `ddiastExecuted` (56 bytes, `ddheapatomic.Uint64`, 56 bytes).
   - In `ddiastHookReady`, after the token test and before `ddiastSafeContext`: `if ddiastCountExecuted.Load() != 0 { ddiastCountExecution(gp) }`.
   - Add `ddiastCountExecution(gp *g)` with `//go:nosplit` and `//go:noinline`: it adds 1 to the counter when `gp.ddiastOwner&(1<<46-1) != 0`.
   - Add `ddiastSetCountExecuted(on bool)` and `ddiastExecutedCount() uint64`, with a `//go:linkname` to `heapranges.wovenSetExecutedCount` and `heapranges.wovenExecutedLowerings`.
2. `heapranges_inject.go`: declare the 2 `woven…` functions and give them to the 2 new variables `runtimeSetExecutedCount` and `runtimeExecutedLowerings` (next to `runtimeSetReadAllReady`).
3. `rangelog.go`: add `SetExecutedCount(on bool)` and `ExecutedLowerings() uint64`. They do nothing and return 0 when the build has no runtime hooks (pattern of `SetReadAllReady` and `DroppedWrites`).
4. `gate.go`: add `const loweringHookPoints = 8`. In `init`, when `runtimeEnabled != nil`, call `telemetry.InstrumentedPropagation.Add(loweringHookPoints)` before `initializeGate`. Add `LoweringHookPoints()` to `internal/taint/heapranges/testcontrol`, so that the tests of other packages can read the value.
5. Run `go generate ./internal/taint/heapranges` and commit the new `orchestrion.yml`. Update the golden data of `TestRuntimeDrift` if it changes.
6. Do not change a guard line in `orchestrion.yml.tmpl` or `otelc.yml`.

### Commit 2: `io.ReadAll` (`internal/taint/propagation`)

1. `probe.go`: add `const readAllHookPoints = 1`. In `init`, when `ioWoven` is true, call `telemetry.InstrumentedPropagation.Add(readAllHookPoints)` before `startReadAll`. Put the value in `knobs.ReadAllHookPoints`.
2. `readall.go`: `ReadAll` calls `countReaderCall()` as its first statement.

### Commit 3: the heartbeat (`internal/instrumentation/heartbeat`)

1. Add `func init() { heapranges.SetExecutedCount(config.TelemetryVerbosity == config.LogLevelDebug) }`. The configuration is loaded in the `init` of `internal/config`, which runs first.
2. Add `var reportedLowerings atomic.Uint64`. In the `debug` part of `Report`:
   `cnt := telemetry.ExecutedPropagation.Swap(0)`; then `if n := heapranges.ExecutedLowerings(); n != 0 { cnt += n - reportedLowerings.Swap(n) }`; submit `executed.propagation` when `cnt != 0`.

### Commit 4: tests and benchmarks

The table below gives the new tests. Also:

1. Update the tests that assert the exact total of `instrumented.propagation`: `hookedFunctions` in `internal/taint/propagation/propagationtest/fmt_telemetry_test.go` gets `knobs.ReadAllHookPoints` and `testcontrol.LoweringHookPoints()` of `heapranges`. Update each test of `executed.propagation` that calls `io.ReadAll` with a request owner.
2. `benchmarks/overhead/overhead_test.go`: add `BenchmarkRuntimeLoweringsCounted`. It runs the operations of `BenchmarkRuntimeLowerings` with `heapranges.SetExecutedCount(true)` and a request owner on the goroutine of each sub-benchmark. It skips when `heapranges.Enabled()` is false.

### Before the pull request leaves draft

1. Run the benchmarks of criteria 7 and 8 on the base commit and on the head (6 runs each, orchestrion, `DD_IAST_ENABLED=true`, `DD_IAST_TAINT_TRACKING_ENABLED=true`), and put the 2 tables of medians in the pull request description.
2. Delete `_docs/design.md` and `_docs/plan.md` in 1 commit.

## Acceptance criteria and checks

"Woven" means: the test runs with `go tool orchestrion go test` and with `scripts/otelc-test.sh`, and skips in a plain build.

| # | Criterion | Check |
|---|---|---|
| 1 | `instrumented.propagation` includes 8 + 1, with taint tracking on and off | The existing telemetry tests of `propagationtest` (`fmt_telemetry_test.go`, `text_telemetry_test.go`, `text_start_test.go`, woven) assert that the total equals `hookedFunctions`, with taint tracking on and off. They pass with the new value of `hookedFunctions`. |
| 2 | The constant 8 agrees with the rules of the 2 tools | `TestLoweringHookPoints` (`internal/taint/heapranges/drift_test.go`, plain build): counts the `heap.lowering.*` rules in `orchestrion.yml` and the `lowering_*` rules in `otelc.yml`, and compares each with `loweringHookPoints`. |
| 3 | With the flag on and a request owner, each runtime operation adds exactly 1 (clean and tainted input); 2 for `growsliceBuf` when it calls `growslice` | `TestExecutedLowerings` (woven, `heaprangestest`): a table with 1 row for each of the 8 hook points, each with clean input and tainted input, and 1 row for `growsliceBuf` that does not fit in its buffer. Each row asserts the exact increase of `heapranges.ExecutedLowerings()`. |
| 4 | 0 with no request owner; 0 with the flag off | Same test: the same rows with no owner, and with `SetExecutedCount(false)`, assert an increase of 0. |
| 5 | `io.ReadAll` adds exactly 1 for each call with an owner; 0 with no owner; 0 for the self-test | `TestReadAllExecutedPropagation` (woven, `propagationtest`): asserts the increase of `telemetry.ExecutedPropagation` for 3 calls with an owner (3), 1 call with no owner (0), and `knobs.FailSelfTest`/restart (0). |
| 6 | The heartbeat reports the sum, each execution 1 time | `TestReportExecutedLowerings` (`heartbeat_test.go`): `heartbeat` reads the runtime count through the package variable `executedLowerings = heapranges.ExecutedLowerings`, and an `export_test.go` helper lets the test replace it. Heartbeat 1 with 7 hook executions and a runtime count of 5 reports 12; heartbeat 2 with a runtime count of 9 reports 4; heartbeat 3 with no change reports nothing. With verbosity `information`, nothing is reported. |
| 4 | The flag follows the verbosity | `TestExecutedCountFollowsVerbosity` (woven, `heaprangestest/exec_test.go` pattern): a child process with `DD_IAST_TELEMETRY_VERBOSITY=debug` counts 1 concatenation with an owner; a child process with the default verbosity counts 0. |
| 7 | With a verbosity that is not `debug`, the runtime operations are not slower | `BenchmarkRuntimeLowerings` and `BenchmarkSmallStringBytes/clean`, base and head, in the pull request description. Accepted: the median of `BenchmarkSmallStringBytes/clean` changes by less than 0.5 ns. `git diff <base> -- '*.tmpl' '*otelc.yml'` shows no change of a guard line. |
| 8 | The cost with `debug` is known | `BenchmarkRuntimeLoweringsCounted` on the head and `BenchmarkRuntimeLowerings` on the head, in the pull request description. |
| 9 | Same results with the 2 tools, on Go stable and gotip | CI: the required checks of the pull request pass. |

## Commands that must pass before each push

```console
go build ./... && go vet ./...
go test -shuffle=on ./...
go tool orchestrion go test -shuffle=on ./...
scripts/otelc-test.sh -shuffle=on
go generate ./internal/taint/heapranges && git diff --exit-code -- internal/taint/heapranges/orchestrion.yml
```

## Risks

| Risk | Answer |
|---|---|
| The new statement stops the inlining of `ddiastHookReady` and slows each guard. | The count is in a function that is not inlined, so the new code in `ddiastHookReady` is 1 load and 1 branch. Criterion 7 measures it. If the median of `BenchmarkSmallStringBytes/clean` changes by 0.5 ns or more, stop and report: this is a design question. |
| A test of the flag changes the count of a test that runs in parallel. | The tests that turn the flag on do not use `t.Parallel`, set the flag back in `t.Cleanup`, and assert an increase on their own goroutine with their own owner. The verbosity test uses child processes. |
| An existing test asserts an exact total and fails. | Commit 4, step 1 updates these tests. A change of an assertion must only add the new hook points or the new `io.ReadAll` count. |

## Out of scope

- The hooks that already count (`fmt`, `strings`, `bytes`, `strconv`, `net/url`, `bufio`, the readers, the JSON decoders).
- A `debug` condition for the other hooks.
- A change of a metric name, of a tag or of the heartbeat period.
