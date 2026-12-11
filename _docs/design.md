# Design: count each execution of a source in the `executed.source` metric

## Outcome

The telemetry metric `executed.source` (namespace `iast`, tag `source_type`) adds 1 each time a source gives request data to the application, in a request that is analyzed. Today it adds 1 only when a new source record is made, so it is too low. After this change, the count does not depend on the result of the labelling.

- **Decision asked:** approve this design (yes, or corrections).
- **Main risk:** the count of `http.request.parameter` includes calls of `url.Values.Get` on values that the application built (see "Known limits"). The count of `http.request.header` goes down (1 for each request, not 1 for each header value).
- **Size:** about 70 production lines in 7 files, and changes in 6 test files.

## Why

The 4 other Datadog tracers that have this metric (Java, Python, .NET, Node.js) add 1 each time a source hook runs. dd-iast-go adds 1 only when it makes a source record (`internal/taint/owner/records.go`, `addSourceLocked`, and `internal/taint/owner/body.go`, `bodyLabel`). It misses:

- a second read of the same value;
- a value shorter than 2 bytes, or longer than the size limit;
- a read when the record table or the text arena of the request is full, when the label is refused, or when the request owner is busy.

So the metric is too low when the feature is under load. This metric is how the team knows if the feature is used.

## The counting rule

`executed.source` adds 1 for a source execution when these 2 conditions are true:

1. Taint tracking is on.
2. The request is analyzed: the call has a request owner, and this owner is live.

No other condition applies. The value can be empty, short, long, clean or already labelled. The record table can be full. The owner can be busy.

What "1 source execution" is, for each kind of source:

| Source | Origin | Adds 1 for |
|---|---|---|
| `url.Values.Get` | `http.request.parameter` | each call |
| `(*Request).FormValue`, `PostFormValue` | `http.request.parameter` | each call |
| `(*Request).PathValue`, `chi.URLParam`, `chi.URLParamFromCtx`, `(*chi.Context).URLParam` | `http.request.path.parameter` | each call |
| `(*Request).Cookie` | `http.request.cookie.value` | each call that finds the cookie |
| `(*Request).Cookies`, `CookiesNamed` | `http.request.cookie.value` | each cookie that the call returns |
| `taint.TaintString`, `taint.TaintBytes` (manual source) | the origin that the caller gives | each call |
| Request body `Read` (HTTP/1 and HTTP/2) | `http.request.body` | each request, at the first `Read` that returns 1 byte or more |
| Request URI, path, query string, headers (labelled when the request starts) | `http.request.uri`, `.path`, `.query`, `.header` | each request, for each of these 4 origins that has 1 non-empty value or more |

## Decisions, each with its reason

### 1. The count is made in the Go functions that the hooks call, not in the code that the tools add

The code that Orchestrion and otelc add to `net/http`, `net/url` and chi does not change. The count is made in `internal/taint/owner`, on the path that `sources.QueryValue`, `RequestParameter`, `CookieValue`, `PathParameter` and `BodyRead` already call.

- Reason: there is 1 implementation for the 2 tools, so the 2 tools give the same counts with no added work. The hook manifest and the 2 tool files stay as they are, so no customer build can break because of this change.
- Effect: the cookie hooks count each cookie that they give (the added code calls `CookieValue` 1 time for each cookie), and `Cookie` adds 0 when the cookie is not found. Rejected option: a new function that the added code calls 1 time at the entry of each hook. It gives "1 for each call" for the cookie hooks too, but it changes the text of each hook in the tool files of both tools, for a difference that has no use in a dashboard.

### 2. Accessors: find the owner first, count, then do the checks on the value

Today `owner.Relabel` stops early for a value shorter than 2 bytes and for a value that has no label, before it looks for the owner. The new order in `owner.Relabel` is:

1. Stop if taint tracking is off or if no owner table exists (not changed).
2. Find the owner (`fromContext`: the handle in the request context, else the owner of the goroutine) and pin it. If no live owner: stop, add 0.
3. Add 1 to `executed.source` for the origin of the hook.
4. Do the checks on the value and the relabel, with the owner and the pin of step 2. There is no second lookup.

`sources.relabel` no longer returns for a short value: it always calls `owner.Relabel`.

- Reason: the count must not depend on the value. The owner is necessary to know that the request is analyzed.
- Cost: with taint tracking on, each accessor call now makes 1 context lookup (`ctx.Value`) and 1 pin (2 atomic operations), also for a value that has no label. Before, a value with no label paid only 1 bitmap check. This cost is accepted: values that come from the request already pay it, and the accessors themselves are not hot loops. `url.Values.Get` has no context, so it only reads the owner of the goroutine.
- Not changed: the `taint.dropped` counters. A call with no owner adds to "owner not found" only where it does today (after the label check), so this PR changes no other metric.

### 3. Body: 1 for each request, not 1 for each `Read`

The body hook runs for each `Read` call. The count is made 1 time for each request, at the first `Read` that returns 1 byte or more for the registered body of a live owner. A new atomic flag in the request slot records it, and it is cleared when the slot is reused. The count is made before the slot lock is taken, so a busy owner and a full record table do not lose it.

- Reason: with 1 for each `Read`, the number depends on the buffer size of the application (a 1 MiB body gives 1 count or 2000 counts). It then says nothing about use.
- A `Read` that returns 0 bytes adds 0: no request data was given.

### 4. Data labelled at request start: 1 for each origin, for each request

`labelRequest` adds 1 for each of the 4 origins (URI, path, query string, header) when the request has 1 non-empty value or more of this origin. It does not use the result of `addSource`, the size limits, or the limit of 64 header values.

- Reason: these values have no accessor hook, so "each execution" has no natural meaning. 1 for each origin and each request is the .NET rule for request data, and it answers "in how many requests is this source present".
- Effect: the header count goes down. Today a request adds 1 for each header value that gets a record (64 at most). After the change it adds 1.
- A request with no query string adds 0 for `http.request.query`: the source did not give data.

### 5. The 2 old count sites are removed, and the manual source API counts at its entry

`telemetry.ExecutedSource.Add` is removed from `addSourceLocked` and from `bodyLabel`.

- Reason: with 2 rules in the code, a value can be counted 2 times (1 time at the hook, 1 time at the record).

The public functions `taint.TaintString` and `taint.TaintBytes` let an application declare a source by hand. They call `owner.AddSource`, which counts today through `addSourceLocked`. With the old site removed, `owner.AddSource` counts at its entry with the same rule as the accessors: owner found and live, add 1, then the checks on the value. `taint.TaintBytes` no longer returns for a short or long value before this call.

- Reason: a manual source is a source execution. Without this, the removal of the old site makes these 2 functions add 0, which is a new telemetry defect.
- A call with an origin that the package does not know adds 0 (there is no counter for it).

## Known limits (go in the known-limits document of the stack)

- **`url.Values.Get` is not specific to a request.** Go has no accessor that is only for the query of a server request. The hook counts each `Values.Get` call that runs in a goroutine of an analyzed request, also on a `url.Values` that the application built (for example for an outgoing call). So `http.request.parameter` can be higher than the number of reads of request parameters. Rejected option: count only when the value has a label. The count then depends on propagation (a decoded value is a new string), which is the defect that this change removes.
- **Java counts with no request condition.** dd-iast-go counts only in an analyzed request, as Python and .NET do. With taint tracking off, the count is 0.
- **Goroutines that the handler starts:** `url.Values.Get` and `(*chi.Context).URLParam` have no context argument, so a call in a new goroutine has no owner and adds 0. The other accessors use the request context and count there too.

## Constraints

- **Isolation:** the counters are process-wide atomic numbers with the origin as the only tag. They hold no request data. The change adds no label and no record, so it cannot attribute data to a wrong request.
- **Effect when off:** with taint tracking off, the hooks do not run the new code (`EnterSource` returns false first, and `Relabel` and `LabelBody` check `heapranges.Enabled`). The count is 0, and no added work is done.
- **Host safety:** the context lookup and the count run inside the existing `heapranges.Recover` guard of `Relabel` and `LabelBody`, so a panic in a `Value` method of an application context does not reach the application. The new code takes no lock and makes no allocation.
- **Compatibility:** the metric name, its namespace and its tag do not change. Only the values change: higher for the accessors, lower for the headers.
- **Rollout and recovery:** the change ships with the PR stack, at position 14, on top of the chi PR. Taint tracking is off by default. To recover, set `DD_IAST_TAINT_TRACKING_ENABLED=false`, or revert this PR (it changes no data format).

## Files that change

| File | Change |
|---|---|
| `internal/taint/sources/accessors.go` | `relabel` no longer returns for a short value |
| `internal/taint/owner/api.go`, `relabel.go` | new order in `Relabel` and in `AddSource`: owner, pin, count, then the value checks |
| `taint/taint.go` | `TaintBytes` no longer returns for a short or long value before the call |
| `internal/taint/owner/body.go`, `slots.go` | body flag in the slot, count at the first read, cleared at slot reuse; old count removed |
| `internal/taint/owner/request.go` | 1 count for each origin at request start |
| `internal/taint/owner/records.go` | old count removed |
| 6 test files (list in "Acceptance criteria") | new expected values, new cases |

## Acceptance criteria

| # | What it proves | Kind of check |
|---|---|---|
| 1 | 2 reads of the same value add 2, for `FormValue`, `url.Values.Get`, `Cookie`, `PathValue` and the chi accessors | End-to-end test in `_integration/otelc` (`sources_test.go`, `chi_test.go`), run with Orchestrion and with otelc |
| 2 | The count does not depend on the labelling: a value of 1 byte, an empty value, a full record table and a busy owner each add 1 for an accessor call, and for a `taint.TaintString` and a `taint.TaintBytes` call | Unit test in `internal/taint/owner/ownertest`, and in `taint` for the 2 manual functions |
| 3 | A body read with 3 `Read` calls adds 1; a full record table still adds 1; a `Read` of 0 bytes adds 0; a slot that is used again counts again | Unit test in `internal/taint/owner/ownertest`, and 1 end-to-end case |
| 4 | A request with 70 header values, a path and a query string adds 1 for each of `uri`, `path`, `query`, `header`; a request with no query string adds 0 for `query` | Unit test (`telemetry_counters_test.go`), and the 2 `hostile_test.go` files (64 becomes 1) |
| 5 | No owner adds 0; an owner that ended adds 0; taint tracking off adds 0 for all origins | Unit test, and the existing "off" modes of `chi_test.go` and `switch_test.go` |
| 6 | The heartbeat sends the new values with the same metric name and tag | The existing heartbeat check of `telemetry_counters_test.go`, with the new expected values |
| 7 | No other metric changes: the `taint.dropped` and `instrumented.source` values of the existing tests are the same | Existing tests stay green with no change of their expected values for these metrics |
| 8 | No effect when off, no new allocation | The existing tests with taint tracking off, and the existing allocation tests, stay green |

Each new or changed test must fail without the production change (checked 1 time by the Builder).
