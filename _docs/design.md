# Count the runtime and io.ReadAll propagation hooks in the propagation metrics

## Summary

- **Outcome:** the telemetry metrics `instrumented.propagation` and `executed.propagation` include the 8 runtime hooks of the string and slice operations, and the `io.ReadAll` hook. Today these 9 hooks add nothing to the 2 metrics.
- **Decision:** `executed.propagation` adds 1 for each invocation of a hook in a request that is analyzed, with or without taint in the data. The runtime hooks count only when the telemetry verbosity is `debug`. This is the unit of the Java, Node.js and .NET tracers.
- **Main risk:** a cost in the string operations of the process. With a verbosity that is not `debug`, the new work is 1 read of a flag, and a prototype shows no measurable change. With `debug`, each operation of a request takes about 3 ns to 12 ns more on 1 thread.
- **Size:** about 60 changed lines in 6 Go files, the generated `orchestrion.yml`, and tests.

## Problem

`instrumented.propagation` tells Datadog how many propagation hooks a build has. `executed.propagation` tells how many times they run; the heartbeat reports it only when the telemetry verbosity is `debug`. The hooks of `fmt`, `strings`, `bytes`, `strconv`, `net/url`, `bufio`, the readers and the JSON decoders add to the 2 counters. 2 groups of hooks do not:

| Hook group | Hook points | Where |
|---|---|---|
| Runtime operations: `concatstrings`, `concatbytes`, `slicebytetostring`, `stringtoslicebyte`, `stringtoslicerune`, `slicerunetostring`, `growslice`, `growsliceBuf` | 8 | `internal/taint/heapranges` |
| `io.ReadAll` | 1 | `internal/taint/propagation` |

The 2 values are too low, and the runtime hooks do the most frequent propagations (`a + b`, `[]byte(s)`, `append`).

## How the hooks work today

A runtime hook has 2 parts:

1. An inline guard at the start of the runtime function, for example in `concatstrings`:
   `if ddiastHeapGate.Load() == 1 && ddiastHookReady(1) && ddiastTaintedStrings(a) { return ddiastHeapConcatstrings(a) }`
2. A hook body (`ddiastHeapConcatstrings`, …). It runs only when the input has taint. It calls the original function with a one-shot token, and `ddiastHookReady` returns false for that call.

The `io.ReadAll` hook calls the wrapper `propagation.ReadAll` only when taint tracking is on and the goroutine has a request owner.

## What the other tracers do

| Tracer | When `executed.propagation` adds 1 | Verbosity |
|---|---|---|
| Java | Each execution of an instrumented propagation call site. The count code is added to the call site only with `debug`. | `debug` |
| Node.js | Each invocation of a taint tracking method that asks for the request context (`getContextDebug`), before any test for taint. | `debug` |
| .NET | At the start of each propagation function (`OnExecutedPropagationTelemetry`), before any test for taint, when the request has an IAST context. | `debug` |
| Python | It does not send this metric. | — |

The 3 tracers that send the metric agree: 1 for each invocation of a propagation hook in a request, with or without taint, and the count runs only with `debug`.

## Decisions

### 1. The unit of `executed.propagation` for the runtime hooks

**1 for each invocation of a runtime hook point in a goroutine that has a request owner, with or without taint in the input, only when the telemetry verbosity is `debug`.**

Reasons:

- It is the unit of the Java, Node.js and .NET tracers, so the metric has the same meaning for each language.
- It is the unit of the other Go hooks: `fmt` and the readers add 1 for each call in a request that is analyzed, with or without taint.
- The `debug` condition keeps the cost away from a normal process. The other Go hooks do not have this condition, but they are not on the path of each string operation.

Measured with a prototype (Apple M5 Pro, arm64, orchestrion, taint tracking on, clean input, 6 runs, median):

| Operation | Before | After, verbosity not `debug` | After, `debug`, with a request owner |
|---|---|---|---|
| `[]byte(s)` of 8 bytes, no allocation | 8.7 ns | 8.8 ns | not measured |
| `a + b`, 64 bytes each | 57 ns | 55 ns | 63 ns |
| `string(b)`, 64 bytes | 33 ns | 28 ns | 34 ns |
| `[]byte(s)`, 64 bytes | 35 ns | 28 ns | 37 ns |
| `append` that grows, 64 bytes | 46 ns | 45 ns | 54 ns |
| `append` in a stack buffer | 20 ns | 21 ns | 22 ns |

The operations that allocate have a noise of about 10 ns between runs. Read the table this way: with a verbosity that is not `debug`, there is no measurable change. With `debug`, the fastest run of each operation is 3 ns to 12 ns slower on 1 thread. With many threads, the cost is higher, because all the threads write 1 counter. This is accepted for `debug`. The pull request reports the measured values of the final code.

Option not selected: **1 for each run of a hook body (only when the input has taint).** It has no cost for clean data, but the number would not have the meaning that it has in the other tracers.

### 2. Where the runtime count is

```go
// in runtime_inject.go
var ddiastCountExecuted ddheapatomic.Uint32 // 1 when the verbosity is debug

var ddiastExecuted struct {
	_     [56]byte
	count ddheapatomic.Uint64
	_     [56]byte
}

func ddiastHookReady(hook uint64) bool {
	gp := getg()
	if gp.ddiastOwner>>ddiastTokenShift == hook { // the call that a hook body makes to the original function
		gp.ddiastOwner &^= ddiastTokenMask
		return false
	}
	if ddiastCountExecuted.Load() != 0 {
		ddiastCountExecution(gp) // not inlined: adds 1 when the goroutine has a request owner
	}
	return ddiastSafeContext(gp)
}
```

- The count is in `ddiastHookReady`, which each guard already calls. So the guard lines in `orchestrion.yml.tmpl` and `otelc.yml` do not change.
- The count is after the token test. The call that a hook body makes to the original function is not counted, so an operation with tainted input counts 1, not 2.
- The counter never resets. The padding keeps it away from the other runtime variables.
- `heapranges.SetExecutedCount(bool)` sets the flag, and `heapranges.ExecutedLowerings()` returns the counter (0 in a build without the hooks). The start code that knows the telemetry verbosity turns the flag on when the verbosity is `debug`. At each heartbeat, `heartbeat.Report` adds the increase since the last heartbeat to the value of `executed.propagation`. This is the pattern of `heapranges.DroppedWrites()`: the runtime cannot import the telemetry package.

Options not selected:

- A counter for each processor: the guard would have to hold its thread on the processor. Too much code for a cost that exists only with `debug`.
- A count in the guard lines of the 2 rule files: 16 changed lines in 2 files that must stay equal, for the same result.

### 3. `instrumented.propagation` for the runtime hooks

`heapranges` adds the constant `loweringHookPoints = 8` to `telemetry.InstrumentedPropagation` in its `init`, when the build has the runtime hooks (`runtimeEnabled != nil`). It does this also when taint tracking is off, when the platform is not supported and when the self-test fails: the metric tells what the build has. This is the rule of `instrumented.source`.

A drift test asserts that the constant is the number of `heap.lowering.*` rules in `orchestrion.yml` and of `lowering_*` rules in `otelc.yml`.

### 4. `io.ReadAll`

- `instrumented.propagation`: the `init` of `internal/taint/propagation/probe.go` adds 1 when `ioWoven` is true.
- `executed.propagation`: `propagation.ReadAll` adds 1 at its start when the goroutine has a request owner and taint tracking is on. It is the condition of the `bufio` and reader hooks (`countReaderCall`), with or without taint in the data, at each verbosity. The self-test of the wrapper has no owner, so it adds 0. A call that finds no free observer still adds 1: the hook ran.

### 5. A call that goes through 2 hook points counts 2

Each hook point counts its own invocations:

- `growsliceBuf` calls `growslice` when the result does not fit in the stack buffer. This `append` counts 2.
- `io.ReadAll` grows its result with `append`. Each growth counts 1, and the `io.ReadAll` call counts 1.

This is the same in the other tracers: a propagation function that calls a second instrumented function counts the 2 invocations.

## Constraints

- **Isolation:** the guard lines do not change. With taint tracking off, the gate stops each guard at its first test, as before: no new work. With taint tracking on and a verbosity that is not `debug`, the new work is 1 read of a flag.
- **Both tools:** the runtime code is 1 file (`runtime_inject.go`) for orchestrion and otelc. `orchestrion.yml` is generated again with `go generate`. The 2 tools must give the same counts.
- **Compatibility:** no change of a metric name, of a tag or of the verbosity rule. The 2 values become larger.
- **Rollout and recovery:** no new setting. A revert of the pull request restores the old counts.

## Acceptance criteria

| # | Criterion | Check |
|---|---|---|
| 1 | In a build with the hooks, `instrumented.propagation` includes 8 for the runtime hooks and 1 for `io.ReadAll`, with taint tracking on and off | Unit test in a woven build; 1 run in a child process with taint tracking off |
| 2 | The constant 8 agrees with the rules of the 2 tools | Drift test (not woven) |
| 3 | With `debug` and a request owner, each of the 8 runtime operations adds exactly 1, with clean input and with tainted input (2 for `growsliceBuf` when it calls `growslice`) | Table test in a woven build |
| 4 | A runtime operation adds 0 with no request owner, and 0 when the verbosity is not `debug` | Table test in a woven build |
| 5 | `io.ReadAll` adds exactly 1 for each call with a request owner; 0 with no owner; the self-test adds 0 | Unit test in a woven build |
| 6 | The heartbeat reports the sum of the 2 counters in `executed.propagation`, and reports each execution 1 time only | Unit test of `heartbeat.Report` with 2 heartbeats |
| 7 | With a verbosity that is not `debug`, the runtime operations are not slower | `BenchmarkRuntimeLowerings` and `BenchmarkSmallStringBytes/clean`, before and after, in the pull request description; the diff shows no change of a guard line |
| 8 | The cost with `debug` is known | `BenchmarkRuntimeLowerings` with `debug` and a request owner, before and after, in the pull request description |
| 9 | Same results with orchestrion and otelc, on Go stable and gotip | CI |
