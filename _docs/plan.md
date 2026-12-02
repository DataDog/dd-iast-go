# Plan — revision 2

### Changes from revision 1

- Woven tests move to the new package `internal/taint/owner/ownertest`, with test hooks in `internal/taint/owner/internal/knobs`; `instrumentation/httptrace/httptrace.go` is the anchor file of the new rules. Reason: a woven test inside `internal/taint/owner` makes an `otelc` import cycle.
- Owner start calls `AttachSnapshotArea` right after `StartOwner`; a failure adds 1 to the "no snapshot area" counter and the owner stays usable; the fake range backend has this function (steps 4 and 7).
- The span finish path has one order: `nil` check in `spans.Finished`, then `heapranges.Enabled()`, then the missing-wrapper check, then the live-owner fast path and the slot scan (steps 8, 10 and 14); the Risks table gives the cost for a service that uses only one of the 2 integrations.
- `enter` clears the bypass bit before the gate check; `BeforeHandle` gets its span with `tracer.SpanFromContext`; the state word has a transition bit for start and cleanup, with a rollback when `StartOwner` fails; `serverSpanID` is an `atomic.Uint64`; generations start at 1; a capacity of 0 gives no owner (steps 4, 9 and 10).
- A source record and its copy-arena space are given back when `heapranges.Set` returns false (step 5).

Plan for the PR `feat(taint): add the request owner and the origin registry`.
Document tier: **Large** (contract of the design and plan pilot). Reason: the
PR changes the woven runtime that other PRs of the stack also change (a new
field of `runtime.g`), it changes the `(*Span).Finish` path that the weak
crypto detections use, and it must be rebased onto a PR that does not exist
yet. So each stage below has its own checkpoint and recovery.

> **Rule for the code of this PR.** Code, comments, test names, test data,
> golden files, generated files, CI job and step names, the hook manifest and
> the sentinel never contain a criterion ID, a stack PR name, a decision
> number, a section number, or a Multica key. The references to sections of
> `_docs/design/taint-tracking-v0.md` in this file are for the reviewers only.
> Write comments that describe the behavior instead.

## Execution brief

**Outcome.** Each sampled HTTP request served by the dd-trace-go `net/http`
or chi integration gets one **owner**: a slot in a fixed table, with a
generation number, its source records, its copy budget and its snapshot area.
The owner closes when its own server span finishes. Every access to an owner
is checked against the generation, never waits, and never reaches another
owner. The public `taint` package gets the test source API (`TaintString`,
`TaintBytes`, `IsTaintedString`, `IsTaintedBytes`). Taint tracking stays off
by default.

**Approved design.** `_docs/design/taint-tracking-v0.md` on
[DataDog/dd-iast-go#92](https://github.com/DataDog/dd-iast-go/pull/92) at
`e63900b`: sections 1.3.1 to 1.3.4 (owner, handle, registry rules,
attribution), 1.2.7 (snapshot area of each owner), 1.9 (gate), 1.10.5 (proof
at the first server span), 3.5 items 11 to 14 (concurrency), 3.6 (owner
copies and snapshot areas).

**Base.** `romain.marcadier/heap-taint-ranges`
([DataDog/dd-iast-go#114](https://github.com/DataDog/dd-iast-go/pull/114),
head `d89ef662ec25357788e354051fa840a1002c5568`). When the branch of the
runtime propagation PR (`feat(taint): propagate heap taint ranges through
runtime string and slice operations`) exists, this PR is rebased onto it
(step 19).

**First action.** Create the change on top of the base and commit this file
as `_docs/plans/request-owner-and-origin-registry.md` with the message
`wip(plan): add the request owner and the origin registry`. The path follows
the repository `AGENTS.md` ("Plans" section) and the earlier plan files of the
stack (`_docs/plans/heap-taint-ranges.md`).

**Main risk.** The proof that the server wrappers are installed must read the
component and the type of a finished span. dd-trace-go v2.12.0 has no public
API that reads them (only the test-only `AsMap`). Step 14 reads 2 unexported
fields under the span lock, after a `reflect` layout check, and disables only
this check (not taint tracking) when the layout is different. In a service
that uses only one of the 2 integrations, this read runs on each finished span
while taint tracking is on; step 14 measures its cost.

**Size.** About 3 700 changed lines: 1 700 of code and rules, 2 000 of tests.
Agent time: stage 1 about 3 hours, stage 2 about 5 hours, stage 3 about 8
hours, stage 4 about 5 hours (CI runs included).

### Words used in this plan

| Word | Meaning |
|---|---|
| Owner | The analysis state of one sampled request: one slot of the owner table. |
| Slot, generation | The index of the owner in the table (0 to 63), and a 40-bit counter that starts at 1 and grows each time that the slot is given to a new request. `heapranges.Owner` packs both. |
| State word | One `atomic.Uint64` for each slot: the generation (bits 0 to 39), the transition bit (40), the live bit (41), the closing bit (42) and the pin count (bits 43 to 63). |
| Transition bit | Set while one goroutine starts the owner of a slot or cleans it. No other operation uses a slot with this bit. |
| Pin | An accessor adds 1 to the pin count with a CAS that also checks the generation, the live bit and the closing bit. Unpin removes 1. |
| Handle | An immutable value that identifies the owner of one request: owner, server span ID, and the address of the bytes of `r.RequestURI`. It is in the request context. |
| Goroutine word | A new 64-bit field of `runtime.g`. Bits 0 to 45 hold the owner of the handle. Bit 63 is the bypass bit of the server wrappers. |
| Bypass bit | Set by a server wrapper just before it calls the original function. The prologue of that function clears it and runs the original body. |
| Installed bit | One bit for each server wrapper, set by its prologue each time that it runs. |
| Fake range backend | A test implementation of the `heapranges` functions that the owner package calls, so that the registry tests run without a woven runtime. |
| Foreign | A tainted range whose origin is not a source of the current owner. It never makes a finding. |
| The sampling PR | The merged stack PR `fix(spans): keep findings and capacity correct around root span finish`; it added `spans.SamplingDecision`. |

### Out of scope

- The coarse origins at owner start (path, query, headers), the request body
  registration and the body `Read` hooks: the `net/http` sources PR.
- Sinks, the owner lookup of a sink, marks at a sink, and reports of
  injections: the sink PR. This PR only gives the attribution function.
- The sensitive bit of an origin and the evidence builder: the evidence PR.
- The init self-test of the other hooks, the expected-hook manifest entries
  and sentinel steps for the server wrappers: the sentinel gets an HTTP step
  in the `net/http` sources PR.
- The escape-analysis gate with the list of approved deltas: the text
  propagation PR. This PR records the escape diff of its 2 wrappers (step 17).
- Owners for servers that dd-trace-go does not trace (decision 12 of the
  design).

## Starting conditions

- Verified (`git rev-parse HEAD` on the base checkout): the base head is `d89ef662ec25357788e354051fa840a1002c5568`.
- Verified (`internal/taint/heapranges/owner.go`): `OwnerOf`, `StartOwner`, `EndOwner`, `OwnerLive` exist; `Owner` is `slot<<40 | generation`; `MaxOwners` is 64.
- Verified (`internal/taint/heapranges/runtime_inject.go:2312`): `StartOwner` returns false unless the gate is Live, for generation 0, and for a generation that is not larger than the last one of the slot; `EndOwner` also retires the snapshot area of the owner.
- Verified (`internal/taint/heapranges/runtime_inject.go:2339` and `:2363`): `AttachSnapshotArea` needs a live owner, takes one 64 KiB area from the slabs, and returns false when none is free; without it, `ddiastStoreSnapshot` fails, so every `Exposed` label of that owner has the unknown origin when it is used. The runtime-side `Copy` and `Map` also store snapshots for their owner, so the area must exist before any hooked copy of the owner, not only before `TaintBytes`.
- Verified (`internal/taint/heapranges/gate.go`, `initializeGate`; `heapranges_inject.go:533`): when taint tracking is on, the init probe moves the gate from Armed to Live, so "go Off" at the first request means `heapranges.Trip` (Live to Tripped, terminal); `Enabled()` is false when the gate is Off or Tripped.
- Verified (`internal/taint/heapranges/runtime_inject.go`, the origin masks): an origin has the generation in bits 0 to 39, the slot in bits 40 to 45, the source index in bits 46 to 53, and the sensitive bit 54. Generation 0 is the unknown origin.
- Verified (`internal/spans/annotation.go:134`, `internal/spans/orchestrion.go:26`): `SamplingDecision(span)` exists; `Finished` returns early for a `nil` span, for non-root spans and when IAST is disabled.
- Verified (`scripts/otelc-test.sh:100-110`, and `go list` on the base): the script tests one package at a time, only the packages whose tests import `internal/build` (today: `iast/crypto/cipher`, `iast/crypto/hash`, `internal/build`, the 3 `internal/spans/regression` packages and `internal/taint/heapranges/heaprangestest`); otelc adds a file to that package that imports the rule packages, so a woven test inside a package that a rule package imports makes an import cycle.
- Verified (`instrumentation/spans/spans.go`): an otelc rule directory has a public anchor package that blank-imports the implementation.
- Verified (`internal/taint/heapranges/internal/knobs/knobs.go`): test hooks for woven tests are exported function variables of an `internal/knobs` package, set by the implementation and read by the test packages.
- Verified (`iast/crypto/hash/otelc_decl_md5.go`): a declaration file that otelc copies into a dependency has only `go:linkname` declarations and imports `unsafe`; it does not import the dd-iast-go implementation, so no cycle comes from it.
- Verified (dd-trace-go v2.12.0, `instrumentation/httptrace/before_handle.go:69` and `httptrace.go:53`): `BeforeHandle(cfg, w, r)` returns `(http.ResponseWriter, *http.Request, func(), bool)` with the span only in the context of the returned request; `StartRequestSpan(r, opts...)` returns `(*tracer.Span, context.Context, FinishSpanFunc)`; `BeforeHandle` calls the private `startRequestSpan`, not `StartRequestSpan`.
- Verified (dd-trace-go v2.12.0): the component of `net/http` server and client spans is `net/http` (`contrib/net/http/v2/internal/wrap/handler.go:34`, `roundtrip.go:148`); the chi component is `go-chi/chi.v5` (`contrib/go-chi/chi.v5/v2/chi.go:26`); server spans get the type `web` (`instrumentation/httptrace/httptrace.go:106`).
- Verified (dd-trace-go v2.12.0, `ddtrace/tracer/span.go:82`, `:131`, `:178`, `:514`): `AsMap` is test-only and not safe for concurrent use; the component is kept in the unexported field `integration`, under the field `mu` (`locking.RWMutex`, an alias of `sync.RWMutex` in normal builds, `internal/locking/mutex_sync.go:18`).
- Verified (dd-trace-go v2.12.0, `ddtrace/tracer/tracer.go:1063`): spans come from a pool, so a `*tracer.Span` address can be reused; owners match spans by span ID only.
- Verified (Go 1.26.11 and 1.27.4 sources, `runtime/proc.go`): `gdestroy(gp *g)` exists with the same body in both minors and clears `gp.labels`; `newproc1` copies the labels of the parent but no other field, so a new field is not inherited.
- Verified (pinned otelc, `tool/internal/instrument/apply_raw.go:50`): raw code supports `{{ .FuncArgument N }}`, so the otelc prologue does not name the parameters.
- Verified (`scripts/otelc-test.sh`): the script rejects an argument that is not a flag, so `-run` must be written `-run='^Name$'`.
- Verified (`internal/config/config.go:82`): `MaxConcurrentRequests` can be 0.
- Verified (`_integration/otelc/go.mod`): the integration module does not require the dd-trace-go `net/http` or chi contrib modules yet; versions `v2.12.0` of both and `github.com/go-chi/chi/v5 v5.3.0` are what chi.v5 v2.12.0 requires.
- Assumed: the tags of a start option reach `setTagLocked`, so `integration` is set before the handler runs. Step 14 proves it with a real tracer (a `net/http` server span is detected; a client span is not).
- Unknown: whether the runtime propagation PR adds its own field to `runtime.g` → read its branch before step 19 (`git show <head>:internal/taint/heapranges/orchestrion.yml.tmpl`); if it adds a bypass field, keep both fields at the rebase and record it in the PR description.

## Steps

Each stage ends with one commit (`jj commit`) whose tests pass. The commit
message of each stage is given in the stage title. Tests in
`internal/taint/owner` never import `internal/build` (they are unwoven unit
tests with the fake range backend). Every woven test of the owner is in
`internal/taint/owner/ownertest`.

### Stage 1 — the goroutine word in the runtime (`feat(taint): add a request owner field to goroutines`)

1. **The woven runtime has the goroutine word** — add the field `ddiastOwner uint64` to `runtime.g` in `internal/taint/heapranges/orchestrion.yml.tmpl` and `internal/taint/heapranges/otelc.yml`; add the `nosplit` functions `ddiastGoroutineOwner` and `ddiastSetGoroutineOwner` (they use `getg()`) to `internal/taint/heapranges/runtime_inject.go`, pushed to new function variables in `internal/taint/heapranges/owner.go` (`GoroutineOwnerWord`, `SetGoroutineOwnerWord`; nil-safe: 0 and no-op when not woven); add a prologue of `runtime.gdestroy` for both tools that sets the field to 0 → `go generate ./internal/taint/heapranges/ && go tool orchestrion go test -shuffle=on ./internal/taint/heapranges/... && scripts/otelc-test.sh -shuffle=on` → expect the generated `orchestrion.yml` check, the import graph test and the codegen checks to pass.
2. **The drift test covers the new runtime target** — add `gdestroy` to `runtimeFunctions` in `internal/taint/heapranges/drift_test.go` → `GOTOOLCHAIN=go1.26.11 go test ./internal/taint/heapranges/ -run='^TestRuntimeDrift$' -update` and the same with `go1.27.4` → expect each golden file in `internal/taint/heapranges/testdata/` to change only by the `gdestroy` entry.
3. **The goroutine word never leaks to another goroutine** — add `TestGoroutineOwnerWord` in `internal/taint/heapranges/heaprangestest/` → set the word on goroutine A; start goroutine B from A; let 1 000 goroutines exit and start again on one P → expect B and every new goroutine to read 0, A to read its value, and an unwoven `go test` to read 0 and skip the woven part.
   Proves: the owner of a request is never visible on a goroutine that it did not set, also when Go reuses a `g`.

### Stage 2 — the owner table and the registry (`feat(taint): add the request owner table and the origin registry`)

4. **Slots, generations and pins work without waiting** — add `internal/taint/owner/` with `backend.go` (one struct of functions for `StartOwner`, `EndOwner`, `AttachSnapshotArea`, `Set`, `Ranges` and the goroutine word; production values point to `heapranges`) and `slots.go`: the table has `n = min(config.MaxConcurrentRequests, 64)` slots, each with its state word (generation 1 at creation) and `serverSpanID atomic.Uint64`, and is published once with an `atomic.Pointer` CAS on the first sampled request; when `n` is 0, no table is made and `start` returns no owner with no counter; `start` takes a free slot with a CAS that sets the transition bit, stores the span ID, calls `StartOwner`, and on false stores 0 as span ID, clears the transition bit with the same generation and adds 1 to "owner start refused"; on true it calls `AttachSnapshotArea` (on false: adds 1 to "no snapshot area" and goes on), then replaces the transition bit with the live bit and adds 1 to the live-owner count; `close` sets the closing bit with a CAS that checks the generation and the live bit; the goroutine that moves a closing slot with 0 pins to the transition bit cleans it (`EndOwner`, record reset, span ID 0, live-owner count − 1), then frees it with generation + 1 → `go test -shuffle=on -race ./internal/taint/owner/...` → expect `TestSlotProtocolWithFakeBackend`, `TestOwnerWorkIsBounded` and `TestNoAccessToAnotherOwner` to pass: a pinned accessor delays the cleanup, then a stale pin and a stale close are refused; a refused `StartOwner` frees the slot with its generation unchanged; a refused `AttachSnapshotArea` leaves a live owner and 1 count; the first generation is 1; capacity 0 gives no owner and no panic.
   Proves: a pinned accessor delays the reuse of its slot until it unpins, and then a stale write and a stale close against the next owner of the slot are both refused.
   Proves: every pin, start and close finishes after a bounded number of steps (at most 4 CAS tries, at most one scan of the slots), and drops with a counter instead of waiting.
5. **Source records stay inside their bounds and are not lost** — add `records.go`: for each slot, 256 records and a fixed 64 KiB copy arena (allocated with the table); `addSource` pins, calls `TryLock`, refuses values shorter than 2 bytes or longer than 64 KiB, takes the next record and arena space, copies the origin kind, the name (at most 256 bytes, cut at a UTF-8 boundary) and the value (cut to `config.TruncationMaxValue` characters), and calls `Set` with origin `generation | slot<<40 | index<<46` while it holds the lock; when `Set` returns false, it gives back the record and the arena space and adds 1 to "`Set` refused"; past a bound, it calls `Set` with the unknown origin and adds 1 to "registry full" → `go test -shuffle=on -race -run='^TestRecordBoundsWithFakeBackend$' ./internal/taint/owner/` → expect the 257th record and the copy that passes 64 KiB to get no record, the value to be cut to the configured character count, the bytes of a source without a record to be set with the unknown origin, 1 000 refused `Set` calls to leave the record count and the arena use unchanged, and the counters to have the exact expected values.
   Proves: the copies of one owner never pass 64 KiB or 256 records, a new source past a bound gets the unknown origin, a refused label uses no budget, and nothing blocks.
6. **Attribution keeps only the ranges of the current owner** — add `attribute.go`: `Attribute(h, p, n, buf)` reads `Ranges`, keeps a segment with its source only when slot and generation are those of the pinned owner and the range is not in conflict, makes every other range foreign, and cuts the segment list at `config.MaxRangeCount` (the rest is foreign) → `go test -shuffle=on -race -run='^TestAttributionUsesOnlyTheCurrentOwner$' ./internal/taint/owner/` with the fake range backend (ranges of 2 live owners, of an ended generation, of the unknown origin, in conflict, and 70 ranges) → expect segments with sources only for the current owner, and copied source values that do not change when the owner closes later.
   Proves: attribution never names a source of another request or of an ended request, and the evidence has at most the configured number of segments.
7. **The drop reasons are counted** — add to `internal/instrumentation/telemetry/telemetry.go` a fixed array `TaintDropped` indexed by reason (owner table full, owner start refused, no owner found, busy, stale handle, registry full, `Set` refused, no snapshot area), `TaintedRequests`, and `ServerWrapperMissing`; submit them in `internal/instrumentation/heartbeat/heartbeat.go` as `taint.dropped` (tag `reason:<name>`), `request.tainted` and `taint.wrapper.missing` → `go test -shuffle=on -race -run='^TestOwnerTelemetryCounters$' ./internal/taint/owner/ ./internal/instrumentation/...` → expect one count for each drop that the fake range backend provokes (`StartOwner` false, `AttachSnapshotArea` false, `Set` false, a full table, a held lock) and the heartbeat to send the 3 metrics.

### Stage 3 — the server wrappers, the close at span finish, and the self-check (`feat(taint): bind an owner to each traced HTTP request`)

8. **The span finish reaches the owner table** — add `RegisterFinishObserver(func(*tracer.Span))` to `internal/spans/orchestrion.go`; in `Finished`, the first statement stays `if span == nil { return }`, the observer runs next, and the existing root and config checks follow; the owner package registers itself in its `init` → `go tool orchestrion go test -shuffle=on ./internal/spans/... ./iast/... && scripts/otelc-test.sh -shuffle=on` → expect all existing span, weak hash and weak cipher tests to pass with no change, and `Finished(nil)` to return with no call to the observer.
9. **One owner for each incoming request** — add `instrumentation/httptrace/httptrace.go` (public anchor package, like `instrumentation/spans/spans.go`, that blank-imports `internal/taint/owner`), `instrumentation/httptrace/orchestrion.yml`, `instrumentation/httptrace/otelc.yml` and `instrumentation/httptrace/otelc_decl_httptrace.go` (`go:linkname` declarations only; a prologue of `BeforeHandle` and of `StartRequestSpan`: `if enter(<wrapper>) { return wrap(<arguments>) }`, arguments through `.Function.Argument N` and `.FuncArgument N`); add `internal/taint/owner/server.go` and `internal/taint/owner/internal/knobs/knobs.go`; `enter` does, in this order: read the goroutine word, and when bit 63 is set clear it and return false; set the installed bit of its wrapper when it is not set yet; return `heapranges.Enabled()`; `wrap` sets bit 63, calls the original function with no `recover` around it, gets the span (`tracer.SpanFromContext(rt.Context())` for `BeforeHandle`, the first result for `StartRequestSpan`), then, under `heapranges.Recover`, reuses the handle of the context only when its `RequestURI` address is the same non-nil address and its owner is live, else starts an owner when `spans.SamplingDecision` is true, puts the handle in the returned request or context, and writes the goroutine word (0 for a sampled-out request); import `instrumentation/httptrace` in `orchestrion.tool.go` and `otel.instrumentation.go` → `go tool orchestrion go test -shuffle=on -race -run='^TestServerWrappers' ./internal/taint/owner/...` and `scripts/otelc-test.sh -shuffle=on -race -run='^TestServerWrappers'` → expect `TestServerWrappersBindOneOwnerPerRequest` and `TestServerWrappersMatchUnwovenBehavior` in `ownertest` to pass with both tools, and `scripts/otelc-test.sh` to list `internal/taint/owner/ownertest` with no import cycle.
   Proves: the handle is in the request context and in the goroutine word; it is reused for the same request (`r.WithContext`, `r.Clone`, `http.StripPrefix`, chi inside a traced `net/http` handler) and never for a new request built with `http.NewRequestWithContext(r.Context(), …)`.
   Proves: the wrapped functions return the same values, and an application panic inside them goes up unchanged, woven and unwoven (the same test asserts the same results in both builds); a trip between `wrap` and the prologue never leaves bit 63 set.
10. **The owner closes with its own server span** — the finish observer in `server.go` runs in this order: (a) return when `heapranges.Enabled()` is false; (b) when an installed bit is missing and the span-field check is on, run the check of step 14; (c) return when the live-owner count is 0; (d) compare the span ID with `serverSpanID.Load()` of each slot, and close the match with the generation that it read from the state word (the cleaner also clears the goroutine word of the current goroutine when it holds this owner) → `go tool orchestrion go test -shuffle=on -race -run='^TestOwnerClosesWithItsServerSpan$' ./internal/taint/owner/...` and the otelc command → expect: the finish of a child span or of a chi span inside a `net/http` span does not close the owner; the finish of the server span closes it; a pooled span with a new ID does not close the next owner; a finish while a slot has the transition bit closes nothing; with taint tracking off, the observer reads no slot (a knob counts the slot reads).
11. **Stale handles are refused with the real tracer** — add `TestStaleOwnerHandleIsRefused` in `ownertest`: 1 slot; a knob pauses `TaintString` while it is pinned; the server span finishes; a new request gets no owner while the pin is held; after the release, the next request gets the slot with generation + 1; then `TaintString` with the old context and a second `Finish` of the old span are both refused → `go tool orchestrion go test -shuffle=on -race -run='^TestStaleOwnerHandleIsRefused$' ./internal/taint/owner/...` and `scripts/otelc-test.sh -shuffle=on -race -run='^TestStaleOwnerHandleIsRefused$'` → expect the same result with both tools, no race report, and the "stale handle" counter to be 1 or more.
    Proves: a stale handle cannot write into the next owner of its slot, and a stale finish cannot close it.
12. **A detached lookup during slot reuse sees the old owner or none** — add `TestRequestSlotIndexHasNoDataRace` in `ownertest`: real tracer (`mocktracer.Start`), 2 slots, 10 000 requests through `httptrace.BeforeHandle`; a goroutine detached from each request holds its handle; a knob stops it between the load of the handle and the pin while the slot closes and is given to the next request → `go tool orchestrion go test -shuffle=on -race -run='^TestRequestSlotIndexHasNoDataRace$' ./internal/taint/owner/...` and `scripts/otelc-test.sh -shuffle=on -race -run='^TestRequestSlotIndexHasNoDataRace$'` → expect no race report, and each lookup to return the old owner or none, never the new one.
    Proves: a lookup that races with the reuse of its slot can never reach the next request.
13. **Sampled-out requests use no slot** — add `TestSampledOutRequestsUseNoSlot` in `ownertest`: 2 slots, `RequestSamplingPct` 50, span IDs given with `tracer.WithSpanID` and classed in advance with `spans.SamplingDecision`; 2 sampled-out requests are held in their handlers while 2 sampled requests arrive → `go tool orchestrion go test -shuffle=on -run='^TestSampledOutRequestsUseNoSlot$' ./internal/taint/owner/...` and `scripts/otelc-test.sh -shuffle=on -run='^TestSampledOutRequestsUseNoSlot$'` → expect the 2 sampled requests to get owners and their weak hash findings, and the sampled-out requests to have no owner, no annotation and a goroutine word of 0.
    Proves: sampled-out requests take no owner slot and no annotation slot, so sampled requests still get both.
14. **A missing server wrapper turns taint tracking off** — in `server.go`, at `init`, a `reflect` layout check finds the fields `mu` (`sync.RWMutex`), `integration` and `spanType` (`string`) of `tracer.Span`; the check of step 10 (b) reads these 2 fields under `mu.RLock`, and for a span of type `web` with the component `net/http` (wrapper `BeforeHandle`) or `go-chi/chi.v5` (wrapper `StartRequestSpan`) whose installed bit is not set, it calls `heapranges.Trip` with a reason that names the wrapper, logs one line and adds 1 to `ServerWrapperMissing`; on a layout mismatch the check is off for the process, with one log line, and taint tracking stays on; add `BenchmarkSpanFinishWithWrapperCheck` (finish of a child span with one installed bit missing, against both bits set) → `go tool orchestrion go test -shuffle=on -run='^TestMissingServerWrapper' ./internal/taint/owner/...`, the otelc command, `go test -shuffle=on -run='^TestServerSpanLayoutCheck$' ./internal/taint/owner/` and `go tool orchestrion go test -run='^$' -bench='^BenchmarkSpanFinishWithWrapperCheck$' ./internal/taint/owner/ownertest/` → expect `TestMissingServerWrapperTurnsTaintOff` (a knob hides one installed bit; a `net/http` server span trips the gate once with one log line; a `net/http` client span and a span of another component do not; with taint tracking off nothing is read) and `TestServerSpanLayoutCheck` (a fake layout turns off only the check) to pass, and the benchmark result to be written in the PR description.
    Proves: a build where a server wrapper did not apply stops taint tracking at the first server span of that integration, with one log line that names the wrapper, and the application and the weak crypto detections still work.

### Stage 4 — the public API, the integration test and the PR (`feat(taint): add the test source API`)

15. **The public API uses the current owner** — implement in `taint/taint.go`: `type Origin string` with one constant for each origin kind of section 1.6 of the design; `TaintString(ctx, s, origin, name) bool` and `TaintBytes(ctx, b, origin, name) bool` (owner from the context handle, else from the goroutine word; `addSource` of step 5 with the `Immutable` kind for a string and `Exposed` for bytes); `IsTaintedString(ctx, s) bool` and `IsTaintedBytes(ctx, b) bool` (true when the attribution has at least one segment of the current owner); add `TestTaintAPIUsesTheCurrentOwner` and `TestRegistryBounds` in `ownertest`, and `TestTaintAPIWhenNotWoven` in `taint` → `go tool orchestrion go test -shuffle=on -race -run='^(TestTaintAPI|TestRegistryBounds)' ./taint/ ./internal/taint/owner/...` and `scripts/otelc-test.sh -shuffle=on -race -run='^(TestTaintAPI|TestRegistryBounds)'` → expect: true under its owner; false in the context of another live request, after the server span finished, with no owner, for a string constant (and the record budget unchanged), and for bytes changed after `TaintBytes` (snapshot compare); a request whose snapshot area could not be attached (knob) gets false for `TaintBytes` values and true for `TaintString` values; the bounds of step 5 hold with the real `Set`; every function returns false when taint tracking is off or not woven.
    Proves: the test source API reports taint only for the request that set it, and never after that request ended.
    Proves: with the real heap ranges, the copies of one owner never pass 64 KiB or 256 records, and a new source past a bound gets the unknown origin.
16. **The real integrations bind owners** — add the contrib `net/http` and chi.v5 modules (`v2.12.0`) and `github.com/go-chi/chi/v5 v5.3.0` to `_integration/otelc/go.mod`, and `_integration/otelc/owner_test.go` with `TestSampledOutRequestsUseNoSlot` (the scenario of step 13, served by `httptest.NewServer`: for each request, one handler made with `WrapHandler` of `github.com/DataDog/dd-trace-go/contrib/net/http/v2` and `WithSpanOptions(tracer.WithSpanID(id))`, and one chi router with `Middleware(WithSpanOptions(tracer.WithSpanID(id)))` of the chi.v5 contrib; one handler or router for each request, so that each span ID is used once) → `go -C _integration/otelc tool orchestrion go test -shuffle=on -run='^TestSampledOutRequestsUseNoSlot$' . ./internal/...` and `go -C _integration/otelc tool otelc go test -shuffle=on -run='^TestSampledOutRequestsUseNoSlot$' . ./internal/...` → expect the same result with both tools: sampled requests have owners and findings, sampled-out ones have neither.
    Proves: with the real `net/http` and chi integrations, sampled-out requests use no owner slot and no annotation slot.
17. **The full check passes** — run, in this order: `gofmt -l .`; `golangci-lint run ./...` (v2.15.0) in the root and in `_integration/otelc`; `go tool checklocks ./...`; `go test -shuffle=on ./...`; `go tool orchestrion go test -shuffle=on -race ./...`; `scripts/otelc-test.sh -shuffle=on -race`; the integration command of step 16 without `-run`, with both tools; the "Feature off" tests of CI with `DD_IAST_TAINT_TRACKING_ENABLED` unset; the escape diff `go build -gcflags=all=-m=2` of `github.com/DataDog/dd-trace-go/v2/instrumentation/httptrace`, woven against unwoven; the clean-room scan of `_docs/plans/heap-taint-ranges.md` ("Clean-room similarity scan (reproducible)") with the new files as inputs; and the ID scan `jj diff --from romain.marcadier/heap-taint-ranges --to @ --name-only | grep -v '^_docs/' | xargs grep -nE '\b(AC-[A-Z0-9-]+|S[0-9]{1,2}|X1|ROMAIN-[0-9]+)\b'` → expect no output from the linters and the ID scan, every test to pass, the weak hash, weak cipher and deduplication tests to be unchanged, the escape diff to be empty (or each new line to be written in the PR description with its `testing.AllocsPerRun` result), and the scan to find no copy.
18. **The draft PR is open** — push with `jj git push` (signed commits) and open a draft PR against `romain.marcadier/heap-taint-ranges` → `gh pr create --draft --repo DataDog/dd-iast-go --base romain.marcadier/heap-taint-ranges --head romain.marcadier/request-owner-registry` → expect a PR whose title is `feat(taint): add the request owner and the origin registry`, whose description has the criterion → test → CI job map, the sentence "No code in this PR is copied from PR #39, #52 or #58.", the scan result, the escape diff result, the benchmark of step 14 and a review guide by stage, and no Multica key and no word "design".
19. **The PR is on top of the runtime propagation PR** — when its branch exists: `jj rebase -b @ -d <its bookmark>`; resolve the conflicts in `orchestrion.yml.tmpl`, `otelc.yml`, `runtime_inject.go` and the drift goldens by keeping both changes; run `go generate ./internal/taint/heapranges/` and the `-update` commands of step 2; `gh pr edit --base <its branch>`; then run all of step 17 again → expect the same results as step 17 on the new base, with CI green on both tools and both Go versions.
    Proves: the owner and the registry work together with the runtime propagation hooks, end to end, with both tools.

## Tests

New tests. Each woven test in `ownertest` that needs taint tracking on runs
its body in a child process of the test binary, started with
`DD_IAST_ENABLED=true DD_IAST_TAINT_TRACKING_ENABLED=true` and
`-test.run='^<name>$'`; the child gets `GOCOVERDIR` from
`DD_IAST_TEST_GOCOVERDIR`, so CI merges its coverage. A woven test skips its
woven part when `build.Instrumented()` is false.

| Test | Package | Build |
|---|---|---|
| `TestGoroutineOwnerWord` | `internal/taint/heapranges/heaprangestest` | woven and unwoven |
| `TestSlotProtocolWithFakeBackend` | `internal/taint/owner` | unwoven, `-race` |
| `TestOwnerWorkIsBounded` | `internal/taint/owner` | unwoven, `-race` |
| `TestNoAccessToAnotherOwner` | `internal/taint/owner` | unwoven, `-race` |
| `TestRecordBoundsWithFakeBackend` | `internal/taint/owner` | unwoven, `-race` |
| `TestAttributionUsesOnlyTheCurrentOwner` | `internal/taint/owner` | unwoven, `-race` |
| `TestOwnerTelemetryCounters` | `internal/taint/owner` | unwoven |
| `TestServerSpanLayoutCheck` | `internal/taint/owner` | unwoven |
| `TestServerWrappersBindOneOwnerPerRequest` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestServerWrappersMatchUnwovenBehavior` | `internal/taint/owner/ownertest` | woven and unwoven |
| `TestOwnerClosesWithItsServerSpan` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestStaleOwnerHandleIsRefused` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestRequestSlotIndexHasNoDataRace` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestSampledOutRequestsUseNoSlot` | `internal/taint/owner/ownertest` and `_integration/otelc` | woven |
| `TestMissingServerWrapperTurnsTaintOff` | `internal/taint/owner/ownertest` | woven |
| `BenchmarkSpanFinishWithWrapperCheck` | `internal/taint/owner/ownertest` | woven |
| `TestTaintAPIUsesTheCurrentOwner` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestRegistryBounds` | `internal/taint/owner/ownertest` | woven |
| `TestTaintAPIWhenNotWoven` | `taint` | unwoven |

The commands are in the steps. The CI jobs that run them already exist:
"Unit Tests" (both tools, both Go versions), "Race" (both tools),
"Integration Tests" (both tools, both Go versions) and "Feature off". No CI
file changes: `scripts/otelc-test.sh` finds `ownertest` because its tests
import `internal/build`.

## Acceptance criteria

- [ ] A pinned accessor delays the reuse of its slot; after the reuse, a stale write and a stale close are refused (`TestStaleOwnerHandleIsRefused`, `-race`, both tools; `TestSlotProtocolWithFakeBackend`).
- [ ] A lookup from a detached goroutine during slot reuse gets the old owner or none, with no race report, over 10 000 requests with 2 slots (`TestRequestSlotIndexHasNoDataRace`, both tools).
- [ ] Sampled-out requests use no owner slot and no annotation slot, and sampled requests still report, in unit and integration tests (`TestSampledOutRequestsUseNoSlot`, both tools).
- [ ] Owner copies stay under 64 KiB and 256 records; values are cut to `DD_IAST_TRUNCATION_MAX_VALUE` characters; past a bound the source gets the unknown origin; a refused `Set` uses no budget; the counters are exact (`TestRegistryBounds`, both tools; `TestRecordBoundsWithFakeBackend`).
- [ ] Owner start attaches the snapshot area right after `StartOwner`; a failed attach is counted and only `Exposed` labels of that owner become unknown (`TestSlotProtocolWithFakeBackend`, `TestTaintAPIUsesTheCurrentOwner`).
- [ ] No operation of the registry waits: pins, starts and closes are bounded, and busy paths drop with a counter (`TestOwnerWorkIsBounded`).
- [ ] No access reaches another owner, and attribution names only sources of the current owner (`TestNoAccessToAnotherOwner`, `TestAttributionUsesOnlyTheCurrentOwner`).
- [ ] The handle is in the request context and in the goroutine word; it is reused only for the same incoming request; the goroutine word is not inherited and is cleared when Go destroys the goroutine (`TestServerWrappersBindOneOwnerPerRequest`, `TestGoroutineOwnerWord`).
- [ ] The span finish path checks `nil` first and does no owner work when taint tracking is off (`TestOwnerClosesWithItsServerSpan`, existing span tests).
- [ ] A missing server wrapper trips taint tracking at the first server span of its integration, with one log line that names the wrapper and one counter; a client span does not; the cost of the check is in the PR description (`TestMissingServerWrapperTurnsTaintOff`, `BenchmarkSpanFinishWithWrapperCheck`).
- [ ] The wrapped dd-trace-go functions return the same results and let panics go up unchanged, woven and unwoven (`TestServerWrappersMatchUnwovenBehavior`).
- [ ] The rules of both tools have the same targets and the same prologue calls (`instrumentation/httptrace/orchestrion.yml` against `otelc.yml`, read by the Tool parity reviewer); `scripts/otelc-test.sh` runs `ownertest` with no import cycle.
- [ ] Taint tracking stays off by default; the weak hash, weak cipher and deduplication tests pass unchanged.
- [ ] Code, tests, golden files and CI contain no criterion ID, stack PR name, decision or section number, or Multica key (ID scan of step 17 is empty).
- [ ] The PR description maps each closed criterion to its test and CI job, and has the clean-room sentence and scan result.

## Approach

**Chosen.** A new package `internal/taint/owner` holds all owner and registry
logic, with unwoven unit tests. Its woven tests are in
`internal/taint/owner/ownertest`, and their test hooks in
`internal/taint/owner/internal/knobs`, as for `heapranges`. The dd-trace-go
wrappers are thin prologues that call `owner` through `go:linkname`; the
public anchor `instrumentation/httptrace` links it in. The runtime only stores
one word for each goroutine. Reasons: the shared Go code is the same for both
tools (repository `AGENTS.md`), the registry can be tested without weaving,
otelc can test the woven package without an import cycle, and the woven
runtime grows by a few lines only.

Implementation choices (the design leaves them to the plan), each with its
reason:

- **Bypass bit in the goroutine word**, not a second `runtime.g` field.
  Reason: the design counts 2 added fields of `runtime.g` (the owner handle,
  and the internal-call token of the JSON PR); one word with a reserved bit
  keeps that count. `enter` clears the bit before the gate check, so a trip
  between the wrapper and the prologue cannot leave it set.
- **Snapshot area attached at owner start**, not at the first `Exposed`
  label. Reason: the runtime-side `Copy` and `Map` store snapshots for their
  owner with no call into Go, so a lazy attach in Go would leave their labels
  unknown; the cost is one 64 KiB area for each live owner, inside the memory
  limit, as section 3.6 of the design counts it.
- **Transition bit in the state word** for start and cleanup. Reason: the
  span ID and the runtime owner are written before the slot is live, so no
  pin and no finish can see a half-started or half-cleaned slot, and a failed
  `StartOwner` rolls back with one CAS.
- **The finish observer is registered by the owner package** into
  `internal/spans`. Reason: `owner` imports `spans` for `SamplingDecision`,
  so `spans` cannot import `owner`; and the existing `Finish` rules of both
  tools do not change.
- **Slot match by span ID, with a scan of at most 64 slots** at span finish,
  after the gate check and a 1-load fast path. Reason: no map and no
  allocation in `Finish`, and the dd-trace-go span pool can reuse a span
  address.
- **Table published with one CAS**, not `sync.Once`. Reason: `sync.Once`
  makes concurrent first requests wait; a lost CAS only wastes one table once.
- **Layout check for the span fields** (rejected: `AsMap`, which is test-only,
  allocates, and is not safe for concurrent use; naming the fields in the
  injected `Finish` code, which breaks the customer build when dd-trace-go
  renames them; a tag check at span start, which needs a hook on every span
  start). A layout mismatch disables only the check, because the wrapped
  functions are public v2 API and a mismatch is more likely a field rename
  than a missing rule.
- **"Off" at the first server span is `heapranges.Trip`.** Reason: the init
  probe already made the gate Live, and the only terminal transition from
  Live is Tripped (section 1.9 of the design); both states make every hook
  return at once.

## Risks

| Risk | Effect | How the plan reduces it |
|---|---|---|
| A rename of `integration`, `spanType` or `mu` in a later dd-trace-go | The missing-wrapper check cannot run | Layout check at init disables only the check with one log line (step 14); the test with a fake layout proves it |
| A service that uses only `net/http` or only chi, with taint tracking on | The installed bit of the other wrapper is never set, so every finished span (database, client, internal) pays one read lock and 2 string compares for the life of the process | Gate check first, so the cost is 0 when taint tracking is off; `BenchmarkSpanFinishWithWrapperCheck` gives the number in the PR description (no gate, decision 9 of the design) |
| A stale handle reaches the next request of its slot | A report with another user's data | Generation in every pin and close, pin blocks cleanup, transition bit during start and cleanup (steps 4, 11 and 12), `-race` with forced interleavings |
| The goroutine word leaks to a reused or child goroutine | Attribution to the wrong request | Cleared in `gdestroy`, not copied by `newproc1`, written for every request, also sampled-out (steps 1, 3 and 9) |
| An analysis panic in a wrapper | Host breakage | Only the code after the original call runs under `heapranges.Recover`; the original call has no `recover` (step 9) |
| An import cycle in the otelc test run | The otelc unit tests cannot build | Woven tests only in `ownertest`; the declaration file has no import; step 9 checks the otelc run |
| No free snapshot area at owner start | `Exposed` labels of that request are unknown (missed findings, never wrong ones) | Counted as "no snapshot area" (step 7); the area count is bounded by the slot count |
| Conflicts at the rebase onto the runtime propagation PR | Broken generated files or goldens | Both PRs change separate lines; step 19 regenerates and runs the full check again |
| Escape of the wrapper arguments through the `go:linkname` call | More allocations in the server path | The escape diff of step 17, written with its measured cost in the PR description |

## Safe stop and recovery

**Invariants at every stop.** Taint tracking is off by default; the weak
crypto tests pass; no commit is pushed with a failing local test; each stage
is one commit that builds and passes its tests.

**Checkpoint and recovery for each stage.**

- Stage 1 checkpoint: the commit of step 3, with both tools green on
  `./internal/taint/heapranges/...`. Recovery: when the `gdestroy` rule does
  not apply with one tool, stop and report the tool output to the Delivery
  Lead (a missing primitive is a design change), then `jj abandon` the stage
  commit.
- Stage 2 checkpoint: the commit of step 7, unwoven tests green with `-race`.
  Recovery: the stage touches only new files and the telemetry package;
  `jj restore` of a file goes back to the stage 1 state.
- Stage 3 checkpoint: the commit of step 14, both tools green. Recovery: when
  the existing span tests fail after step 8, revert step 8 alone and fix the
  observer before the wrappers. When a wrapper rule does not apply with one
  tool, or otelc reports an import cycle, stop: do not ship a rule for one
  tool only, and do not move a woven test back into `internal/taint/owner`.
- Stage 4 checkpoint: the commit of step 16 and the green full check of
  step 17. Recovery: the integration module change is separate, so
  `jj restore _integration/otelc` goes back to stage 3.

**When to stop and send back to design.** Stop and report to the Delivery
Lead when a fact changes the scope, the behavior or a risk: for example when
`StartOwner` cannot be called with the gate Armed in a test that needs it,
when a wrapped function signature differs in a supported dd-trace-go version,
when the benchmark of step 14 shows that the span-field check costs more than
the span finish itself, or when the escape diff shows a new escape that
cannot be measured.

**Last reversible point.** Everything is reversible until the stack merges:
the PR is a draft, and its commits can be changed with `jj` before Romain
approves it. After a push, forward recovery is a new commit on the same
branch, never a force push of a reviewed commit without telling the reviewers.

**Resume.** Read `jj log -r 'romain.marcadier/heap-taint-ranges..@'`, find the
last stage commit, and start at the first step of the next stage.
