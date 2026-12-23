# Send the `executed.tainted` and `request.tainted` telemetry metrics

## Summary

- **Outcome:** the 2 metrics have real values. Both count the same event: a memory object gets its first taint range in a request that is analyzed.
- **Where the count is made:** in the code that is woven into the Go runtime, at the point where a taint write is published. This is the only point that sees each tainted value, also the results of string concatenation.
- **Main risk:** the change is in runtime code. It adds 1 read and 1 atomic add after a successful write of the first taint of an object. It adds no work for an object that has no taint, and no work when taint tracking is off.
- **Cost when on:** 1 read and 1 atomic add for each object that gets its first taint. The benchmark report is not run again.

## Problem

- `executed.tainted`: the heartbeat sends the counter `telemetry.ExecutedTainted`, but no code writes this counter. The metric is never sent.
- `request.tainted`: the root span annotation sends the counter `Annotation.RequestTainted`, but no code writes this counter. The value is always 0. In addition, only a request that has a finding has an annotation that sends telemetry, so a request with taint and no finding sends nothing.

## What the other Datadog tracers do

The shared metric list defines the 2 metrics as counts with no tag:

- `executed.tainted`: "Number of taint operations triggered during a request".
- `request.tainted`: "Number of tainted values at the end of a request".

| Tracer | `executed.tainted` | `request.tainted` |
|---|---|---|
| Java | +1 for each object that is put in the taint map of the request (sources and propagation results). Sent at `DEBUG` verbosity only. | Size of the taint map when the request ends. Sent at `INFORMATION` verbosity. |
| Python | Not sent. | Number of objects tainted in the request. Sent at `INFORMATION` verbosity, only when it is more than 0. |
| .NET | Not sent. | Size of the taint map when the request ends. Sent at `INFORMATION` verbosity. |
| Node.js | Defined, not sent. | Number of tainted objects of the request. Sent at `INFORMATION` verbosity, only when it is more than 0. |

In all 4 tracers, a tainted value is 1 object in the taint map: a source value, or the result of a propagation.

## Definition for Go

Go has no taint map of objects. The taint store keeps byte ranges next to each memory object of the heap. The equivalent of "1 object in the taint map" is: **1 memory object that has 1 taint range or more.**

**Counted event:** a write to the taint store is published, the memory object had no taint range before the write, and it has 1 taint range or more after the write.

- A source label on a request value is 1 event.
- A propagation result (for example the result of a string concatenation, of `fmt.Sprintf`, of a JSON decode) is 1 event.
- A second write of taint to an object that already has taint (for example a second write to the same buffer) is not an event.
- A write that removes taint, or that only adds a sanitizer mark, is not an event.

**Request of the event:**

- For a source label: the request owner of the label. If the label has no owner (the request has no free source record), the request owner of the goroutine.
- For a propagation: the request owner of the goroutine. The write functions already receive it.
- If there is no request owner, or if the owner is not live, the event is not counted. This is the same rule as the existing `executed.propagation` count.

**The 2 metrics:**

| Metric | Value | Verbosity |
|---|---|---|
| `request.tainted` | Sum of the events of the requests that ended since the last heartbeat. Not sent when it is 0. | `INFORMATION` (the default) and `DEBUG` |
| `executed.tainted` | The same sum. Not sent when it is 0. | `DEBUG` only |

**Differences from the other tracers, accepted:**

1. Go labels the request values (URI, path, query, headers) when the request starts. The other tracers taint a value when the application reads it. Thus `request.tainted` in Go also counts request values that the application does not read.
2. An object that is freed before the request ends stays in the count. An exact count at the end of the request needs a scan of the heap.
3. The 2 metrics have the same value in Go. In Java they are almost equal: both count objects that enter the taint map.

## Solution

1. **Runtime code** (`internal/taint/heapranges/runtime_inject.go`):
   - Add 1 counter for each of the 64 request owner slots. Each counter is padded, as the existing counter of executed hooks is, so that 2 requests do not share a cache line.
   - After a successful publish in the 4 write functions that can add ranges (set, copy, apply, map): if the object had no range and now has 1 or more, and the owner is live, add 1 to the counter of the owner slot.
   - Add 1 function that returns the counter of a slot and sets it to 0. It is linked to `internal/taint/heapranges`, as the existing owner functions are.
   - Generate `orchestrion.yml` and `otelc.yml` again from this file.
2. **Request owner** (`internal/taint/owner`): when a slot is cleaned (this runs 1 time for each request owner), end the owner in the runtime first, then take the counter. Add the value to 2 process counters: the new `telemetry.RequestTainted` and the existing `telemetry.ExecutedTainted`.
3. **Heartbeat** (`internal/instrumentation/heartbeat`): send `request.tainted` at `INFORMATION` verbosity and above. Move `executed.tainted` to the `DEBUG` block. Each one is sent only when it is not 0, and is set to 0 when it is sent.
4. **Root span annotation** (`internal/spans`): remove `Annotation.RequestTainted` and `submitTelemetry`. They can only send 0.

## Choices and reasons

| Choice | Selected | Not selected | Reason |
|---|---|---|---|
| Where to count | In the runtime code, at the publish of a write | In the Go hooks of the packages (`fmt`, `strings`, sources) | The runtime lowerings (string concatenation, conversions between `string` and `[]byte`) write taint with no Go hook. A count in the Go hooks misses them, and the metric is then incomplete. |
| What to count | First taint of an object | Each write of taint; or the number of ranges | The other tracers count objects, not writes and not ranges. A buffer that gets 10 writes is 1 value. |
| Value of `request.tainted` | Events during the request | Objects with taint that are alive when the request ends | The exact value needs a scan of the heap for each request. The store has no list of the objects of a request. |
| `executed.tainted` | Same events, `DEBUG` only | A second counter for each write | Java, the only tracer that sends it, counts the same objects as `request.tainted`, at `DEBUG` only. 1 counter is less runtime code. |
| How `request.tainted` is sent | Sum in the heartbeat | 1 submit for each request, from the span finish | A count metric is a sum for each interval, so the result is the same. The slot clean can run inside a hook of the application; a telemetry call there can allocate and can call hooked functions. An atomic add cannot. |
| Zero value | Not sent | Sent as 0 | Python and Node.js do not send 0. The heartbeat already does not send a count of 0. |
| Span tag `_dd.iast.telemetry.request.tainted` | Not added | Added (as .NET and Node.js do) | This module sets no `_dd.iast.telemetry.*` span tag for the other metrics. 1 tag alone is not coherent, and it is not necessary for the telemetry metric. |
| Switch for the count | Always counts when taint tracking is on | A flag that follows the verbosity | The count is not on a hot path: it runs only at the first taint of an object. A flag is 1 more load on each event and 1 more state to test. |

## Constraints

- **Off by default:** not changed. When taint tracking is off, the write functions return before the publish, so the new code does not run. The 2 metrics are not sent.
- **Runtime safety:** the new code does not allocate, takes no lock and calls only functions that are already used at the same points. It runs after the publish, so a retry of a write is not counted 2 times.
- **Wrong request:** a goroutine can still have the owner of a request that ended. The check that the owner is live prevents a count for the next request in the same slot. The counter is also taken after the owner ends. One write that is in progress at that exact time can add 1 to the next request of the slot; this is accepted (a count error of 1, no effect on taint or on findings).
- **Both tools:** the runtime code is the same file for Orchestrion and otelc. The 2 generated rule files come from it.
- **Compatibility:** no public API changes. No environment variable changes. The metric names and types are those of the shared metric list.
- **Rollout and recovery:** the change ships with taint tracking, which is off by default. `DD_IAST_TELEMETRY_VERBOSITY=OFF` stops the 2 metrics. `DD_IAST_TAINT_TRACKING_ENABLED=false` stops the count.

## Acceptance criteria

| What must be true | Kind of check |
|---|---|
| A source label on a clean object counts 1. A second label on the same object counts 0. | Unit test with the woven runtime (`internal/taint/heapranges`) |
| A copy of taint to a clean object counts 1. A copy from a clean source counts 0. A clear and a mark count 0. | Unit test with the woven runtime |
| A write for an owner that ended counts 0. The take function returns the value and sets the counter to 0. | Unit test with the woven runtime |
| When a request owner is cleaned, its count is added to the 2 process counters. | Unit test (`internal/taint/owner`) |
| The heartbeat sends `request.tainted` at `INFORMATION` and `DEBUG`, and `executed.tainted` at `DEBUG` only. A value of 0 is not sent. At `OFF`, nothing is sent. | Unit test (`internal/instrumentation/heartbeat`) |
| A request whose handler makes N more tainted values than a control request gives a `request.tainted` sum that is N more than the control. | Integration test (`_integration/otelc`), run in CI with Orchestrion and with otelc |
| A request that is not analyzed (no request owner) adds 0 to the 2 metrics. | Integration test, both tools |
| With taint tracking off, the 2 counters stay at 0, and `TestNoExtraAllocationsWhenOff` passes. | Integration test, both tools; existing test |
| The runtime drift tests pass on each supported Go version, and the generated rule files are up to date. | Existing CI checks |

Note: each analyzed request has tainted values, because the request values get labels when the request starts. Thus "a request with no tainted value" is a request that is not analyzed.

## Limits that stay

- Taint that is written in a goroutine with no request owner is not counted (a goroutine that the handler starts does not get the owner). The existing `executed.propagation` count has the same limit.
- The count includes objects that are freed before the request ends.
