# Count the runtime and io.ReadAll propagation hooks in the propagation metrics

## Summary

- **Outcome:** the telemetry metrics `instrumented.propagation` and `executed.propagation` include the 8 runtime hooks of the string and slice operations, and the `io.ReadAll` hook. Today these 9 hooks add nothing to the 2 metrics.
- **Decision:** `executed.propagation` adds 1 each time the body of a hook runs in a request that is analyzed. For a runtime hook, the body runs only when the input has taint. So the count is in the path that already does the taint work, and an operation on clean data gets no new instruction.
- **Main risk:** a cost in the string operations of the process. The inline guards of the runtime hooks do not change, and benchmarks before and after the change confirm it.
- **Size:** about 40 changed lines in 5 Go files, the generated `orchestrion.yml`, and tests.

## Problem

`instrumented.propagation` tells Datadog how many propagation hooks a build has. `executed.propagation` tells how many times they run (it is reported only when the telemetry verbosity is `debug`). The hooks of `fmt`, `strings`, `bytes`, `strconv`, `net/url`, `bufio`, the readers and the JSON decoders add to the 2 counters. 2 groups of hooks do not:

| Hook group | Hook points | Where |
|---|---|---|
| Runtime operations: `concatstrings`, `concatbytes`, `slicebytetostring`, `stringtoslicebyte`, `stringtoslicerune`, `slicerunetostring`, `growslice`, `growsliceBuf` | 8 | `internal/taint/heapranges` |
| `io.ReadAll` | 1 | `internal/taint/propagation` |

The 2 values are too low, and the runtime hooks do the most frequent propagations (`a + b`, `[]byte(s)`, `append`).

## How the hooks work today

A runtime hook has 2 parts:

1. An inline guard at the start of the runtime function, for example in `concatstrings`:
   `if ddiastHeapGate.Load() == 1 && ddiastHookReady(1) && ddiastTaintedStrings(a) { return ddiastHeapConcatstrings(a) }`
2. A hook body (`ddiastHeapConcatstrings`, …). It runs only when taint tracking is on and the input has taint. It makes the result on the heap and copies the taint ranges.

There are 7 hook bodies for 8 hook points: `growslice` and `growsliceBuf` use the same body.

The `io.ReadAll` hook calls the wrapper `propagation.ReadAll` only when taint tracking is on and the goroutine has a request owner.

## Decisions

### 1. The unit of `executed.propagation` for the runtime hooks

**1 for each run of a hook body in a goroutine that has a request owner.** That is: 1 for each runtime operation whose input has taint, in a request that is analyzed.

Reasons:

- It is the rule that the other hooks already use: they add 1 each time their hook code runs in a request that is analyzed. For `fmt`, the hook code runs for each call. For a runtime hook, the hook code runs only for tainted input; the inline guard is a filter, not the hook.
- It has no cost for clean data. The inline guard does not change, so a concatenation of clean strings runs the same instructions as before.
- The count is useful: it is the number of taint propagations that the runtime did.

Measured on the code before this change (Apple M5 Pro, arm64, orchestrion, taint tracking on):

| Path | Time for 1 operation | New work with this design |
|---|---|---|
| `[]byte(s)` of 8 bytes, clean input (guard only) | 8 ns | none |
| `[]byte(s)` of 8 bytes, tainted input (hook body) | 204 ns | 1 read of the goroutine owner, 1 atomic add |
| Other clean operations on 64 bytes (`BenchmarkRuntimeLowerings`) | 19 ns to 195 ns | none |

An atomic add with no contention is 1 ns to 2 ns, so the expected cost is about 1 % of the hook body. The pull request reports the measured values.

Option not selected: **1 for each runtime operation in a request that is analyzed, with or without taint.** Each concatenation, conversion and slice growth of a request would read the goroutine owner and do an atomic add on 1 shared counter. This is not measured; the estimate is 1 ns to 2 ns more on an 8 ns path (15 % to 25 %) on 1 thread, and more when many threads write the same counter. The number would also be mostly a count of string operations, not of propagations.

### 2. Where the runtime count is

```go
// in runtime_inject.go
var ddiastPropagations struct {
	_     [56]byte
	count ddheapatomic.Uint64
	_     [56]byte
}

func ddiastCountPropagation() {
	if ddiastGoroutineOwner() != 0 {
		ddiastPropagations.count.Add(1)
	}
}
```

Each of the 7 hook bodies calls `ddiastCountPropagation()` 1 time, at its start. The counter never resets. The padding keeps it away from the other runtime variables, so that it slows no other path.

`heapranges.LoweringPropagations()` returns the counter (0 in a build without the hooks). At each heartbeat, `heartbeat.Report` adds the increase since the last heartbeat to the value of `executed.propagation`. This is the pattern of `heapranges.DroppedWrites()`: the runtime cannot import the telemetry package.

Options not selected:

- A counter for each processor: the hook body would have to hold its thread on the processor. Too much code for a path that already takes about 200 ns.
- A runtime flag that turns the count off when the verbosity is not `debug`: 1 more flag and 1 more start step, to save about 1 % of a slow path. The `fmt` hooks also count at each verbosity.

### 3. `instrumented.propagation` for the runtime hooks

`heapranges` adds the constant `loweringHookPoints = 8` to `telemetry.InstrumentedPropagation` in its `init`, when the build has the runtime hooks (`runtimeEnabled != nil`). It does this also when taint tracking is off, when the platform is not supported and when the self-test fails: the metric tells what the build has. This is the rule of `instrumented.source`.

A drift test asserts that the constant is the number of `heap.lowering.*` rules in `orchestrion.yml` and of `lowering_*` rules in `otelc.yml`.

### 4. `io.ReadAll`

- `instrumented.propagation`: the `init` of `internal/taint/propagation/probe.go` adds 1 when `ioWoven` is true.
- `executed.propagation`: `propagation.ReadAll` adds 1 at its start when the goroutine has a request owner and taint tracking is on. It is the condition of the `bufio` and reader hooks (`countReaderCall`), with or without taint in the data. The self-test of the wrapper has no owner, so it adds 0. A call that finds no free observer still adds 1: the hook ran.

### 5. A call that goes through 2 hooks counts 2

`io.ReadAll` grows its result with `append`. When the bytes have taint, the `growslice` hook body runs, and it adds 1 too. This is correct with the unit of decision 1: each hook body counts its own runs.

## Constraints

- **Isolation:** the inline guards in `orchestrion.yml.tmpl` and `otelc.yml` do not change. With taint tracking off, the gate stops each guard at its first test, as before.
- **Both tools:** the runtime code is 1 file (`runtime_inject.go`) for orchestrion and otelc. `orchestrion.yml` is generated again with `go generate`. The 2 tools must give the same counts.
- **Compatibility:** no change of a metric name, of a tag or of the verbosity rule. The 2 values become larger.
- **Rollout and recovery:** no flag. A revert of the pull request restores the old counts.

## Acceptance criteria

| # | Criterion | Check |
|---|---|---|
| 1 | In a build with the hooks, `instrumented.propagation` includes 8 for the runtime hooks and 1 for `io.ReadAll`, with taint tracking on and off | Unit test in a woven build; 1 run in a child process with taint tracking off |
| 2 | The constant 8 agrees with the rules of the 2 tools | Drift test (not woven) |
| 3 | Each of the 8 runtime operations, with tainted input and a request owner, adds exactly 1 | Table test in a woven build |
| 4 | A runtime operation adds 0 with clean input, and 0 with tainted input and no request owner | Table test in a woven build |
| 5 | `io.ReadAll` adds exactly 1 for each call with a request owner; 0 with no owner; the self-test adds 0 | Unit test in a woven build |
| 6 | The heartbeat reports the sum of the 2 counters in `executed.propagation`, and reports each execution 1 time only | Unit test of `heartbeat.Report` with 2 heartbeats |
| 7 | Clean runtime operations are not slower | `BenchmarkRuntimeLowerings` and `BenchmarkSmallStringBytes/clean`, before and after, in the pull request description; the diff shows no change of a guard line |
| 8 | The cost in the hook body is known | `BenchmarkSmallStringBytes/tainted` with a request owner, before and after, in the pull request description |
| 9 | Same results with orchestrion and otelc, on Go stable and gotip | CI |
