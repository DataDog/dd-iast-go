# Plan — revision 9

### Changes from revision 8

- The starting conditions and the Approach state the span-pool contract of dd-trace-go: the pool is off by default, and an application that turns it on must not use a span after its `Finish` (`ddtrace/tracer/span_pool.go:10-16`); a `Finish` on a recycled pointer finishes the new span itself, so this plan does not support it.
- Step 5 and its "Proves" line keep the same protocol and tests; only the wording of the pooled-span claim now covers the supported use (the single `Finish` of each span).
- Step 11 replaces "a pooled span with a new ID" with a repeated `Finish` under the default tracer, and adds `TestPooledSpanReuseKeepsTheNextOwner` (span pool on, one `Finish` for each span, reused pointer), with both tools.
- Step 12 checks a stale `close` with the old handle and a repeated `Finish` under the default tracer, not a second `Finish` on a recycled pooled pointer.
- The Risks table and the acceptance criteria follow these limits. The protocol, Stage 1 and Stage 2 do not change.

Plan for the PR `feat(taint): add the request owner and the origin registry`.
Document tier: **Large** (contract of the design and plan pilot). Reason: the
PR changes the woven runtime that other PRs of the stack also change (the
goroutine word of `runtime.g`), it changes the `(*Span).Finish` path that the
weak crypto detections use, and it must be rebased onto the runtime
propagation PR. So each stage below has its own checkpoint and recovery.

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
The owner closes when its own server span finishes, also when that finish
races with the start of the owner. Every access to an owner is checked
against the generation, never waits, and never reaches another owner. The
public `taint` package gets the test source API (`TaintString`,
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
head `d89ef662ec25357788e354051fa840a1002c5568`). When the runtime
propagation PR ([DataDog/dd-iast-go#115](https://github.com/DataDog/dd-iast-go/pull/115),
branch `romain.marcadier/heap-taint-propagation`) has its code, this PR is
rebased onto it (step 20).

**First action.** Replace `_docs/plan.md` on the draft PR
[DataDog/dd-iast-go#117](https://github.com/DataDog/dd-iast-go/pull/117)
(branch `romain.marcadier/request-owner-registry`) with this file, in the
existing `wip(plan): add the request owner and the origin registry` commit.
The workflow removes `_docs/plan.md` before the PR leaves draft.

**Main risk.** The proof that the server wrappers are installed must read the
component and the type of a finished span. dd-trace-go v2.12.0 has no public
API that reads them (only the test-only `AsMap`). Step 15 reads 2 unexported
fields under the span lock, after a `reflect` layout check, and disables only
this check (not taint tracking) when the layout is different. In a service
that uses only one of the 2 integrations, this read runs on each finished span
while taint tracking is on; step 15 measures its cost.

**Size.** About 3 900 changed lines: 1 750 of code and rules, 2 150 of tests.
Agent time: stage 1 about 3 hours, stage 2 about 6 hours, stage 3 about 8
hours, stage 4 about 5 hours (CI runs included).

### Words used in this plan

| Word | Meaning |
|---|---|
| Owner | The analysis state of one sampled request: one slot of the owner table. |
| Slot, generation | The index of the owner in the table (0 to 63), and a 40-bit counter that starts at 1 and grows each time that the slot is given to a new request. `heapranges.Owner` packs both. |
| State word | One `atomic.Uint64` for each slot: the generation (bits 0 to 39), the transition bit (40), the live bit (41), the closing bit (42) and the pin count (bits 43 to 63). This plan writes a state as `(G, T, L, C, p)`: generation `G`, then the transition, live and closing bits (0 or 1), then the pin count `p`. A slot is **free** when bits 40 to 63 are 0: `(G, 0, 0, 0, 0)`. |
| Transition bit | Set while one goroutine starts the owner of a slot or cleans it. Only the goroutine whose CAS set it acts on the slot until the slot is free again. No pin can use a slot with this bit. A finish can add the closing bit to a starting slot (step 5). |
| Busy-slot count | One `atomic.Int64` for the table. It is always greater than or equal to the number of slots that are not free. |
| Span identity | The pointer and the span ID of the server span of a slot, in 2 atomic fields. A finish closes a slot only when both match. |
| Pin | An accessor adds 1 to the pin count with a CAS that also checks the generation, the live bit and the closing bit. Unpin removes 1. |
| Handle | An immutable value that identifies the owner of one request: owner, server span ID, and the address of the bytes of `r.RequestURI`. It is in the request context. |
| Goroutine word | The 64-bit field `ddiastOwner` of `runtime.g`. Bits 0 to 45 hold the owner of the handle, bits 46 to 55 are 0, and bits 56 to 63 are the token byte. |
| Token byte | The number of the hooked function that must run its original body once. Numbers 1 to 8 are the runtime hooks of the runtime propagation PR; 9 is the `BeforeHandle` wrapper and 10 is the `StartRequestSpan` wrapper. The prologue of the function with that number sets the byte back to 0. |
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
  propagation PR. This PR records the escape diff of its 2 wrappers (step 18).
- The runtime hooks and their tokens 1 to 8: the runtime propagation PR.
- Owners for servers that dd-trace-go does not trace (decision 12 of the
  design).

## Starting conditions

- Verified (`git rev-parse HEAD` on the base checkout): the base head is `d89ef662ec25357788e354051fa840a1002c5568`.
- Verified (`gh pr view 117 --repo DataDog/dd-iast-go`): the draft PR is open, its head branch is `romain.marcadier/request-owner-registry`, its base is `romain.marcadier/heap-taint-ranges`, and it has only `_docs/plan.md` (revision 2) at `2d1efca91cd9c2cd99a96ef7fea62130bfc6e685`.
- Verified (`gh pr view 115 --repo DataDog/dd-iast-go`, and its `_docs/plan.md`, decision 2 and step 2): the runtime propagation PR is a draft on branch `romain.marcadier/heap-taint-propagation`; it adds the field `ddiastOwner uint64` to `runtime.g` in both tool files, uses bits 56 to 63 as the token byte with numbers 1 to 8, keeps bits 0 to 55 for the owner, and lets only the goroutine itself write the word; it adds no `gdestroy` prologue.
- Verified (`internal/taint/heapranges/owner.go`): `OwnerOf`, `StartOwner`, `EndOwner`, `OwnerLive` exist; `Owner` is `slot<<40 | generation`; `MaxOwners` is 64.
- Verified (`internal/taint/heapranges/runtime_inject.go:2312`): `StartOwner` returns false unless the gate is Live, for generation 0, and for a generation that is not larger than the last one of the slot; `EndOwner` also retires the snapshot area of the owner. So a slot whose `StartOwner` succeeded must be freed with generation + 1.
- Verified (`internal/taint/heapranges/runtime_inject.go:2339` and `:2363`): `AttachSnapshotArea` needs a live owner, takes one 64 KiB area from the slabs, and returns false when none is free; without it, every `Exposed` label of that owner has the unknown origin when it is used. The runtime-side `Copy` and `Map` also store snapshots for their owner, so the area must exist before any hooked copy of the owner.
- Verified (`internal/taint/heapranges/gate.go`, `initializeGate`; `heapranges_inject.go:533`): when taint tracking is on, the init probe moves the gate from Armed to Live, so "go Off" at the first request means `heapranges.Trip` (Live to Tripped, terminal); `Enabled()` is false when the gate is Off or Tripped.
- Verified (`internal/taint/heapranges/runtime_inject.go:1434-1549`, `:1503` and `:1537`; `heaprangestest/internal/initprog/set.go:74`, scenario `live` of `TestSetRespectsOwnerLiveness`): `Set` publishes a new record chain with one CAS and then returns `ctx.complete`, so it can return false after it published a label for part of the input (in the `live` scenario, the range `[8, 12)` keeps origin `b`); every other `false` path publishes nothing (it returns before the publish, poisons the entry, or retires the chain that it could not publish). For `Exposed` memory, the snapshot bytes are stored before the publish and are not given back when the publish fails.
- Verified (`internal/taint/heapranges/breaker.go:20-27`, `gate.go:28-30`, `runtime_inject.go:1435-1441`, `:2312-2329`, `:2339-2341` and `:2413-2420`): `Trip` moves the gate to Tripped for the life of the process, so `Enabled()` then returns false; after a trip, `StartOwner`, `AttachSnapshotArea` and `Set` return false (they need the Live gate), but `EndOwner` and the snapshot retirement do not check the gate, so a cleanup after a trip ends the owner in the runtime and retires its snapshot area.
- Verified (`internal/taint/heapranges/runtime_inject.go`, the origin masks): an origin has the generation in bits 0 to 39, the slot in bits 40 to 45, the source index in bits 46 to 53, and the sensitive bit 54. Generation 0 is the unknown origin.
- Verified (`internal/spans/annotation.go:134`, `internal/spans/orchestrion.go:26`): `SamplingDecision(span)` exists; `Finished` returns early for a `nil` span, for non-root spans and when IAST is disabled.
- Verified (`scripts/otelc-test.sh:100-110`, and `go list` on the base): the script tests one package at a time, only the packages whose tests import `internal/build`; otelc adds a file to that package that imports the rule packages, so a woven test inside a package that a rule package imports makes an import cycle.
- Verified (`instrumentation/spans/spans.go`): an otelc rule directory has a public anchor package that blank-imports the implementation.
- Verified (`internal/taint/heapranges/internal/knobs/knobs.go`): test hooks for woven tests are exported function variables of an `internal/knobs` package, set by the implementation and read by the test packages.
- Verified (`iast/crypto/hash/otelc_decl_md5.go`): a declaration file that otelc copies into a dependency has only `go:linkname` declarations and imports `unsafe`; it does not import the dd-iast-go implementation, so no cycle comes from it.
- Verified (dd-trace-go v2.12.0, `instrumentation/httptrace/before_handle.go:69` and `:101-104`, `httptrace.go:53` and `:147-153`): `BeforeHandle(cfg, w, r)` returns `(http.ResponseWriter, *http.Request, func(), bool)`, with the span only in the context of the returned request, and the span finishes only in the returned `afterHandle`; `StartRequestSpan(r, opts...)` returns `(*tracer.Span, context.Context, FinishSpanFunc)`, and the span finishes only in the returned finish function. So, before a wrapper returns, no other code has the server span or a way to finish it: a finish of this span cannot come before the start stores its span identity, and a finish with the same ID before that is the finish of another span (for example one made with `tracer.WithSpanID`).
- Verified (dd-trace-go v2.12.0): the component of `net/http` server and client spans is `net/http` (`contrib/net/http/v2/internal/wrap/handler.go:34`, `roundtrip.go:148`); the chi component is `go-chi/chi.v5` (`contrib/go-chi/chi.v5/v2/chi.go:26`); server spans get the type `web` (`instrumentation/httptrace/httptrace.go:106`).
- Verified (dd-trace-go v2.12.0, `ddtrace/tracer/span.go:82`, `:131`, `:178`, `:514`): `AsMap` is test-only and not safe for concurrent use; the component is kept in the unexported field `integration`, under the field `mu` (`locking.RWMutex`, an alias of `sync.RWMutex` in normal builds, `internal/locking/mutex_sync.go:18`).
- Verified (dd-trace-go v2.12.0, `ddtrace/tracer/tracer.go:1063` and `:925-944`, `ddtrace/tracer/span_pool.go:10-16`, `ddtrace/tracer/option.go:1682`, `internal/config/config.go:591`): the span pool is off by default; an application turns it on with `tracer.WithSpanPool(true)` or `DD_TRACER_EXPERIMENTAL_SPAN_POOL_ENABLED=true`; then the tracer puts a `*tracer.Span` back in the pool after its trace is processed, so the address can be reused for a later span; the pool contract says that an application that turns it on must not use a span (call a function on it, or log it) after its `Finish`; a `Finish` on a recycled pointer is a call on the new span, and it finishes that new span. Also, without the pool, each span is a new object; and `tracer.WithSpanID` lets 2 distinct live spans have the same ID (`internal/spans/orphan_test.go:190`, `TestFinishedIgnoresOnlyTheOrphanSpan`). So neither the pointer alone nor the ID alone identifies a server span: owners match both.
- Verified (Go 1.26.11 and 1.27.4 sources, `runtime/proc.go`): `gdestroy(gp *g)` exists with the same body in both minors and clears `gp.labels`; `newproc1` copies the labels of the parent but no other field, so the goroutine word is not inherited.
- Verified (pinned otelc, `tool/internal/instrument/apply_raw.go:50`): raw code supports `{{ .FuncArgument N }}`, so the otelc prologue does not name the parameters.
- Verified (`scripts/otelc-test.sh`): the script rejects an argument that is not a flag, so `-run` must be written `-run='^Name$'`.
- Verified (`internal/config/config.go:82`): `MaxConcurrentRequests` can be 0.
- Verified (`_integration/otelc/go.mod`): the integration module does not require the dd-trace-go `net/http` or chi contrib modules yet; versions `v2.12.0` of both and `github.com/go-chi/chi/v5 v5.3.0` are what chi.v5 v2.12.0 requires.
- Assumed: the tags of a start option reach `setTagLocked`, so `integration` is set before the handler runs. Step 15 proves it with a real tracer (a `net/http` server span is detected; a client span is not).
- Unknown: whether the code of the runtime propagation PR still matches its plan for the goroutine word when step 20 starts → read `git show romain.marcadier/heap-taint-propagation:internal/taint/heapranges/otelc.yml` and its `runtime_inject.go`; if the field name, the token bits or the token numbers differ, stop and report the difference to the Delivery Lead before the rebase.

## Steps

Each stage ends with one commit (`jj commit`) whose tests pass. The commit
message of each stage is given in the stage title. Tests in
`internal/taint/owner` never import `internal/build` (they are unwoven unit
tests with the fake range backend). Every woven test of the owner is in
`internal/taint/owner/ownertest`.

### Stage 1 — the goroutine word in the runtime (`feat(taint): add a request owner field to goroutines`)

1. **The woven runtime has the goroutine word** — add the field `ddiastOwner uint64` to `runtime.g` in `internal/taint/heapranges/orchestrion.yml.tmpl` and `internal/taint/heapranges/otelc.yml` (the same name and type as the runtime propagation PR); add to `internal/taint/heapranges/runtime_inject.go` the `nosplit` functions that use `getg()`: read the owner (bits 0 to 45), write the owner (keep bits 46 to 63), set the token byte (keep bits 0 to 55), and take a token (when the byte equals the given number, set it to 0 and return true); push them to new function variables in `internal/taint/heapranges/owner.go` (`GoroutineOwner`, `SetGoroutineOwner`, `SetGoroutineToken`, `TakeGoroutineToken`; nil-safe: no owner, no-op and false when not woven); add a prologue of `runtime.gdestroy` for both tools that sets the whole word of `gp` to 0 → `go generate ./internal/taint/heapranges/ && go tool orchestrion go test -shuffle=on ./internal/taint/heapranges/... && scripts/otelc-test.sh -shuffle=on` → expect the generated `orchestrion.yml` check, the import graph test and the codegen checks to pass.
2. **The drift test covers the new runtime target** — add `gdestroy` to `runtimeFunctions` in `internal/taint/heapranges/drift_test.go` → `GOTOOLCHAIN=go1.26.11 go test ./internal/taint/heapranges/ -run='^TestRuntimeDrift$' -update` and the same with `go1.27.4` → expect each golden file in `internal/taint/heapranges/testdata/` to change only by the `gdestroy` entry.
3. **The goroutine word never leaks to another goroutine** — add `TestGoroutineOwnerWord` in `internal/taint/heapranges/heaprangestest/` → set an owner and token 9 on goroutine A; start goroutine B from A; let 1 000 goroutines exit and start again on one P; write the owner while a token is set, and the token while an owner is set → expect B and every new goroutine to read 0, A to read its values, each writer to keep the bits of the other part, `TakeGoroutineToken(10)` to leave token 9 in place, and an unwoven `go test` to read 0 and skip the woven part.
   Proves: the owner of a request is never visible on a goroutine that it did not set, also when Go reuses a `g`, and the owner bits and the token byte never change each other.

### Stage 2 — the owner table and the registry (`feat(taint): add the request owner table and the origin registry`)

4. **The table, the start and the pin work without waiting** — add `internal/taint/owner/` with `backend.go` (one struct of functions for `Enabled`, `StartOwner`, `EndOwner`, `AttachSnapshotArea`, `Set`, `Ranges` and the goroutine word; production values point to `heapranges`), `internal/taint/owner/internal/knobs/knobs.go` (pause points of the start and the finish, and a hook before each CAS of the slot code; all nil in production) and `slots.go`: the table has `n = min(config.MaxConcurrentRequests, 64)` slots, each with its state word (generation 1 at creation), `serverSpan atomic.Pointer[tracer.Span]` and `serverSpanID atomic.Uint64` (together, the **span identity** of the slot), and is published once with an `atomic.Pointer` CAS on the first sampled request; when `n` is 0, no table is made and `start` returns no owner with no counter. `start(span, id)` (the caller passes `id = span.Context().SpanID()`) returns no owner at once when `span` is nil or `id` is 0 (a span with no ID, for example of a no-op tracer), with no counter; else it does, in this order: (1) add 1 to the busy-slot count; (2) make one pass over the slots and claim a free slot with one CAS from `(G, 0, 0, 0, 0)` to `(G, 1, 0, 0, 0)`; after 4 failed CAS tries, or at the end of the pass with no claim, subtract 1 from the count, add 1 to "owner table full" and return no owner; (3) store `span` in `serverSpan`, then `id` in `serverSpanID` (the ID is stored last, so a finish that reads the ID also reads the pointer); (4) call `StartOwner(slot, G)`; on false, clear the span identity (0 as span ID, then nil as span pointer), store `(G+1, 0, 0, 0, 0)`, subtract 1 from the count, add 1 to "owner start refused" and return no owner; (5) call `AttachSnapshotArea(slot, G)`; on false, add 1 to "no snapshot area" and go on; (6) one CAS from `(G, 1, 0, 0, 0)` to `(G, 0, 1, 0, 0)`; it can fail only when a finish added the closing bit, and step 5 handles that case. `pin(G)` adds 1 with a CAS from `(G, 0, 1, 0, p)` to `(G, 0, 1, 0, p+1)`; it drops at once, as "stale handle", when the state has another generation, and as "busy" when the state has the transition or the closing bit, after 4 failed CAS tries, or when the pin count is full → `go test -shuffle=on -race -run='^(TestSlotProtocolWithFakeBackend|TestOwnerWorkIsBounded|TestNoAccessToAnotherOwner)$' ./internal/taint/owner/` → expect: a refused `StartOwner` leaves the slot free with generation + 1 and the count at 0; a refused `AttachSnapshotArea` leaves a live owner and 1 count; the first generation is 1; capacity 0 gives no owner and no panic; `start(nil, 42)` and `start(span, 0)` claim no slot and leave the count at 0; after the rollback of a refused `StartOwner`, the span identity of the slot is 0 and nil; a pin with an old generation is refused; when the CAS hook makes every CAS fail, `pin` and `start` return after 4 failed tries with one count; a pin never reaches the slot of another owner.
   Proves: pin and start finish after at most one pass over the slots and 4 failed CAS tries, and drop with a counter instead of waiting; a dropped pin or start is a safe miss (no owner, no finding).
5. **A finish never gets lost, also when it races with a start** — in `slots.go`: `finish(span, id)` returns at once when `span` is nil or `id` is 0; else, for each slot, it loads the state, skips the slot when it is free or has the closing bit, loads `serverSpanID` and then `serverSpan`, and skips the slot unless the ID equals `id` **and** the pointer equals `span` (2 distinct live spans with the same ID never match each other's slot; with the span pool on, the tracer reuses a pointer only after the `Finish` of its earlier span, so the single `Finish` of the later span finds the slot of the earlier span already closing or free, and matches only its own slot; a `Finish` on a recycled pointer is outside the pool contract (starting conditions) and is not supported); takes `G` from the loaded state, and then loops **with no try limit** while the state has generation `G`, is not free and has no closing bit: from `(G, 1, 0, 0, 0)` (a start) it CASes to `(G, 1, 0, 1, 0)`; from `(G, 0, 1, 0, 0)` (live, no pin) it CASes to `(G, 1, 0, 1, 0)` and then cleans the slot itself; from `(G, 0, 1, 0, p)` with `p` > 0 it CASes to `(G, 0, 1, 1, p)`; after a failed CAS it loads the state again. `close(G)` of a handle runs the same loop on the slot of the handle, with the generation of the handle. `unpin(G)` loops **with no try limit**: from `(G, 0, 1, 1, 1)` (closing, last pin) it CASes to `(G, 1, 0, 1, 0)` and then cleans the slot itself; from any other `(G, 0, 1, c, p)` it CASes to `(G, 0, 1, c, p−1)`. The cleaner calls `EndOwner(slot, G)`, resets the records, clears the span identity (0 as span ID, then nil as span pointer, so the table keeps no `*tracer.Span` after the cleanup), stores `(G+1, 0, 0, 0, 0)`, and only then subtracts 1 from the count. When the CAS of start step (6) fails, the starter calls `EndOwner(slot, G)`, clears the span identity, stores `(G+1, 0, 0, 0, 0)`, subtracts 1 from the count, adds 1 to "finished during start" and returns no owner. Why this is safe: a failed CAS in these loops means that another goroutine changed the state of the same generation (a pin, an unpin, or the publish of a start), so the loops are lock-free and never wait for a lock; after the closing bit is set, no pin succeeds, so the pin count only goes down; a state with the transition bit is changed only by the goroutine whose CAS set that bit (the starter or the cleaner), except for the closing bit that a finish adds to a starting slot; and each exit from a claimed slot stores generation + 1, so a generation is claimed once, cleaned once, and the count goes down once. Add `TestBusyCountCoversStartingSlots`, `TestFinishDuringStartRollsBack` (both with the knob pause points after each start step (1) to (6)) `TestFinishAndUnpinNeverDrop` and `TestFinishPreservesOtherRequestWithSameSpanID` → `go test -shuffle=on -race -run='^(TestSlotProtocolWithFakeBackend|TestBusyCountCoversStartingSlots|TestFinishDuringStartRollsBack|TestFinishAndUnpinNeverDrop|TestFinishPreservesOtherRequestWithSameSpanID)$' ./internal/taint/owner/` → expect: a pinned accessor delays the cleanup, then a stale pin and a stale close of the next owner are refused; at each pause point, the count is at least the number of slots that are not free; `finish(span, 0)` and `finish(nil, id)` at the pause after (2) change nothing, and a finish of the same span at that pause (before the span identity is stored) is, by the starting conditions, the finish of another span: it finds no slot, and the start publishes its owner; a finish at the pause after (3), (4) or (5) adds the closing bit, the start returns no owner, the fake range backend saw `StartOwner` and then `EndOwner` for that slot and generation, the slot is free with generation + 1, the count is 0 and "finished during start" is 1; a finish at the pause after (6) closes and cleans the live owner, and the count is 0; the next start on that slot gets generation + 1 and `StartOwner` accepts it; in `TestFinishAndUnpinNeverDrop`, the CAS hook makes the first 20 CAS tries of `finish` and of `unpin` fail (before each of them it runs a pin and an unpin on the same slot) while 8 goroutines pin and unpin: every finish sets the closing bit, no pin succeeds after it, the last unpin cleans the slot, `EndOwner` runs once, and the count goes from 1 to 0 once; in `TestFinishPreservesOtherRequestWithSameSpanID`, 2 owners whose server spans are distinct mock-tracer spans made with `tracer.WithSpanID(42)`: the finish of either span closes only its own owner, the other owner stays live and can still be pinned, and then its own finish closes it; `finish(liveSpan, otherID)`, with the pointer of a live slot and another ID, closes nothing; after each cleanup and each rollback, the span identity of the slot is 0 and nil.
   Proves: a pinned accessor delays the reuse of its slot until it unpins, and then a stale write and a stale close against the next owner of the slot are both refused.
   Proves: a finish of the server span that runs at any point of the start of its owner either finds the slot and closes it, or comes before the span ID exists; no owner stays live after its server span finished, and no start waits.
   Proves: a finish, a close or an unpin never gives up, so each finished server span leads to exactly one cleanup of its slot; the slot, its snapshot area and its count are never lost.
   Proves: distinct spans that share a span ID never close each other's owner, a call with the pointer of a slot and another ID closes nothing, and the table keeps no span after a cleanup.
6. **Source records stay inside their bounds, and a published label keeps its record** — (a) in `internal/taint/heapranges`, make the runtime-side `ddiastSet` (`runtime_inject.go`) return a `uint8` result: 0 when it published nothing (every path that returns before the publish, poisons the entry, or retires a chain that it could not publish), 1 when the publish CAS succeeded and `ctx.complete` is true, 2 when the publish CAS succeeded and `ctx.complete` is false; change the declaration `wovenSet` (`heapranges_inject.go`) and the variable `runtimeSet` (`write.go`) to this type; add `type SetResult uint8` with `SetNothing`, `SetComplete` and `SetPartial`, and `SetLabel(p, n, origin, kind) SetResult` (it returns `SetNothing` when not woven); keep `Set` as `SetLabel(...) == SetComplete`, so its `bool` contract and all its callers and tests do not change; update the test doubles of `runtimeSet` (`failure_paths_test.go`); run `go generate ./internal/taint/heapranges/`; add the scenario `label-result` to `heaprangestest/internal/initprog/set.go` and `TestSetLabelResult` to `heaprangestest/set_test.go`. (b) Add `records.go`: for each slot, 256 records and a fixed 64 KiB copy arena (allocated with the table); `addSource` pins, calls `TryLock`, refuses values shorter than 2 bytes or longer than 64 KiB, takes the next record and arena space, copies the origin kind, the name (at most 256 bytes, cut at a UTF-8 boundary) and the value (cut to `config.TruncationMaxValue` characters), and calls `SetLabel` with origin `generation | slot<<40 | index<<46` while it holds the lock (so no other source can take the next record before the result is known); on `SetNothing`, it gives back the record and the arena space and adds 1 to "`Set` refused"; on `SetPartial`, it **keeps** the record and the arena space (that index is never given to another source of this generation) and adds 1 to "partial label"; on `SetComplete`, it keeps them; past a bound, it calls `SetLabel` with the unknown origin and adds 1 to "registry full" → `go generate ./internal/taint/heapranges/`, `go tool orchestrion go test -shuffle=on -run='^(TestSetLabelResult|TestSetRespectsOwnerLiveness)$' ./internal/taint/heapranges/heaprangestest`, `scripts/otelc-test.sh -shuffle=on -run='^(TestSetLabelResult|TestSetRespectsOwnerLiveness)$'` and `go test -shuffle=on -race -run='^(TestRecordBoundsWithFakeBackend|TestPartialSetCannotReuseOrigin)$' ./internal/taint/owner/` → expect: in `TestSetLabelResult` (both tools), `SetNothing` for a stack value, a string constant, an address outside the heap and a process with taint tracking off, `SetComplete` for a heap value with no other label, and `SetPartial` for the `live` overlap (the range `[8, 12)` has the new origin); `TestSetRespectsOwnerLiveness` passes with no change; in `TestRecordBoundsWithFakeBackend`, the 257th record and the copy that passes 64 KiB get no record, the value is cut to the configured character count, the bytes of a source without a record are set with the unknown origin, 1 000 calls that publish nothing leave the record count and the arena use unchanged, and the counters have the exact expected values; in `TestPartialSetCannotReuseOrigin` (the fake range backend publishes a label for the second half of the first input and returns `SetPartial`), the next source gets the next index, the attribution of the first input names the first source and never the second one, the record count is 2, and "partial label" is 1.
   Proves: the copies of one owner never pass 64 KiB or 256 records, a new source past a bound gets the unknown origin, a label that published nothing uses no budget, and nothing blocks.
   Proves: a published label, also a partial one, always keeps its own source record: no later source of the same owner can take its index.
7. **Attribution keeps only the ranges of the current owner** — add `attribute.go`: `Attribute(h, p, n, buf)` reads `Ranges`, keeps a segment with its source only when slot and generation are those of the pinned owner and the range is not in conflict, makes every other range foreign, and cuts the segment list at `config.MaxRangeCount` (the rest is foreign) → `go test -shuffle=on -race -run='^TestAttributionUsesOnlyTheCurrentOwner$' ./internal/taint/owner/` with the fake range backend (ranges of 2 live owners, of an ended generation, of the unknown origin, in conflict, and 70 ranges) → expect segments with sources only for the current owner, and copied source values that do not change when the owner closes later.
   Proves: attribution never names a source of another request or of an ended request, and the evidence has at most the configured number of segments.
8. **The drop reasons are counted** — add to `internal/instrumentation/telemetry/telemetry.go` a fixed array `TaintDropped` indexed by reason (owner table full, owner start refused, finished during start, no owner found, busy, stale handle, registry full, `Set` refused, partial label, no snapshot area), `TaintedRequests`, and `ServerWrapperMissing`; submit them in `internal/instrumentation/heartbeat/heartbeat.go` as `taint.dropped` (tag `reason:<name>`), `request.tainted` and `taint.wrapper.missing` → `go test -shuffle=on -race -run='^TestOwnerTelemetryCounters$' ./internal/taint/owner/ ./internal/instrumentation/...` → expect one count for each drop that the fake range backend and the knobs provoke (`StartOwner` false, `AttachSnapshotArea` false, `SetLabel` with nothing published, `SetLabel` partial, a full table, a held lock, a finish during start) and the heartbeat to send the 3 metrics.

### Stage 3 — the server wrappers, the close at span finish, and the self-check (`feat(taint): bind an owner to each traced HTTP request`)

9. **The span finish reaches the owner table** — add `RegisterFinishObserver(func(*tracer.Span))` to `internal/spans/orchestrion.go`; in `Finished`, the first statement stays `if span == nil { return }`, the observer runs next, and the existing root and config checks follow; the owner package registers itself in its `init` → `go tool orchestrion go test -shuffle=on ./internal/spans/... ./iast/... && scripts/otelc-test.sh -shuffle=on` → expect all existing span, weak hash and weak cipher tests to pass with no change, and `Finished(nil)` to return with no call to the observer.
10. **One owner for each incoming request** — add `instrumentation/httptrace/httptrace.go` (public anchor package, like `instrumentation/spans/spans.go`, that blank-imports `internal/taint/owner`), `instrumentation/httptrace/orchestrion.yml`, `instrumentation/httptrace/otelc.yml` and `instrumentation/httptrace/otelc_decl_httptrace.go` (`go:linkname` declarations only; a prologue of `BeforeHandle` and of `StartRequestSpan`: `if enter(<token>) { return wrap(<arguments>) }`, with token 9 for `BeforeHandle` and 10 for `StartRequestSpan`, arguments through `.Function.Argument N` and `.FuncArgument N`); add `internal/taint/owner/server.go`; `enter(token)` does, in this order: when `TakeGoroutineToken(token)` is true, return false (the original runs); set the installed bit of its wrapper when it is not set yet; return `heapranges.Enabled()`; `wrap` calls `SetGoroutineToken(token)`, calls the original function with no `recover` around it, gets the span (`tracer.SpanFromContext(rt.Context())` for `BeforeHandle`, the first result for `StartRequestSpan`), then, under `heapranges.Recover`, reuses the handle of the context only when its `RequestURI` address is the same non-nil address and its owner is live, else starts an owner with `start(span, span.Context().SpanID())` (steps 4 and 5) when `spans.SamplingDecision` is true, puts the handle in the returned request or context, and writes the owner bits of the goroutine word (no owner for a sampled-out request); import `instrumentation/httptrace` in `orchestrion.tool.go` and `otel.instrumentation.go` → `go tool orchestrion go test -shuffle=on -race -run='^TestServerWrappers' ./internal/taint/owner/...` and `scripts/otelc-test.sh -shuffle=on -race -run='^TestServerWrappers'` → expect `TestServerWrappersBindOneOwnerPerRequest` and `TestServerWrappersMatchUnwovenBehavior` in `ownertest` to pass with both tools, and `scripts/otelc-test.sh` to list `internal/taint/owner/ownertest` with no import cycle.
    Proves: the handle is in the request context and in the goroutine word; it is reused for the same request (`r.WithContext`, `r.Clone`, `http.StripPrefix`, chi inside a traced `net/http` handler) and never for a new request built with `http.NewRequestWithContext(r.Context(), …)`.
    Proves: the wrapped functions return the same values, and an application panic inside them goes up unchanged, woven and unwoven (the same test asserts the same results in both builds); a trip between `wrap` and the prologue never leaves the token byte set.
11. **The owner closes with its own server span** — the finish observer in `server.go` does 2 independent parts, in this order: (a) when the busy-slot count is not 0, run `finish(span, span.Context().SpanID())` of step 5, with **no gate check**, so an owner that was claimed before a trip still closes (the cleaner also clears the owner bits of the goroutine word of the current goroutine when they hold this owner); (b) when `heapranges.Enabled()` is true, an installed bit is missing and the span-field check is on, run the check of step 15. When taint tracking was never on, no start ever ran, so the count is 0: the observer does 1 atomic load and the `Enabled()` check, and reads no slot. After a trip, no new start can run (`enter` returns false and `StartOwner` refuses), so the count drains to 0 when the last claimed owner is cleaned, and the same fast path comes back. Add `TestTripClosesClaimedOwners` in `internal/taint/owner` (unwoven; the fake range backend makes `Enabled`, `StartOwner`, `AttachSnapshotArea` and `Set` follow a test gate; it uses the knob pause points of step 5) with 3 cases: (1) a live owner, a trip, then the finish of its span; (2) a start paused after each of its steps (1) to (5), a trip, then the start goes on, and the finish of its span comes during or after the start; (3) a pinned access, a trip, the finish of the span while the pin is held, then the unpin. Add `TestOwnerClosesWithItsServerSpan`, `TestServerSpanFinishDuringOwnerStart` and `TestPooledSpanReuseKeepsTheNextOwner` in `ownertest` (a knob pauses the start after `AttachSnapshotArea`; the knob callback finishes the real server span on another goroutine and waits for that `Finish` to return, which never waits) → `go test -shuffle=on -race -run='^TestTripClosesClaimedOwners$' ./internal/taint/owner/`, `go tool orchestrion go test -shuffle=on -race -run='^(TestOwnerClosesWithItsServerSpan|TestServerSpanFinishDuringOwnerStart|TestPooledSpanReuseKeepsTheNextOwner)$' ./internal/taint/owner/...` and `scripts/otelc-test.sh -shuffle=on -race -run='^(TestOwnerClosesWithItsServerSpan|TestServerSpanFinishDuringOwnerStart|TestPooledSpanReuseKeepsTheNextOwner)$'` → expect, in `TestTripClosesClaimedOwners`: in each case the slot is free with generation + 1 and the busy-slot count is 0 at the end; `EndOwner` runs 0 times for a start that the trip reached before `StartOwner` (paused after its step (1), (2) or (3)): `StartOwner` refuses, and the start rolls back as in step 4 with "owner start refused" 1 time; `EndOwner` runs exactly once in every case where `StartOwner` succeeded: the live owner, the pinned access, and a start that the trip reached after `StartOwner` (paused after its step (4) or (5)), which either rolls back (finish during the start) or publishes an owner that the later finish cleans; the pinned slot is cleaned by the unpin; after that, 100 span finishes read no slot (a knob counts the slot reads) and never run the missing-wrapper check. Expect, in `ownertest`: the finish of a child span or of a chi span inside a `net/http` span does not close the owner; the finish of the server span closes it; with the default tracer (no span pool), a repeated `Finish` of a server span that already finished closes nothing more and leaves the owner of the next request on that slot live; in `TestPooledSpanReuseKeepsTheNextOwner` (the real tracer, started in the child process with `GOMAXPROCS=1`, `tracer.WithSpanPool(true)` and `tracer.WithAgentAddr` of an `httptest` server that accepts every request), request 1 and then request 2 each call `Finish` once on their own server span, with `tracer.Flush()` between them so that the first span goes back to the pool; the test repeats the pair at most 100 times until the second span has the pointer of the first one, and fails when that never happens; then the owner of request 2 stays live after the finish of request 1, and closes at its own `Finish`; 2 live requests through `BeforeHandle` with `tracer.WithSpanID(42)` in their span options each keep their owner until their own server span finishes; with taint tracking off, the observer reads no slot (a knob counts the slot reads); a finish during the start leaves no handle in the returned context, no owner in the goroutine word, a free slot, and `heapranges.OwnerLive` false for that slot and generation, with both tools.
    Proves: with the real tracer and both tools, a server span that finishes while its owner starts leaves no owner open.
    Proves: with the span pool on and each span finished once (the pool contract), a reused span pointer never closes the owner of a later request.
    Proves: a trip never leaves a claimed owner open: a start that `StartOwner` refuses rolls back at once, and a live owner, a start that `StartOwner` accepted and a pinned access are cleaned when their server span finishes; the fast path of the span finish comes back after the last cleanup.
12. **Stale handles are refused with the real tracer** — add `TestStaleOwnerHandleIsRefused` in `ownertest`: 1 slot; a knob pauses `TaintString` while it is pinned; the server span finishes; a new request gets no owner while the pin is held; after the release, the next request gets the slot with generation + 1; then `TaintString` with the old context, a `close` with the old handle (its generation is no longer the generation of the slot), and a repeated `Finish` of the old server span (default tracer, no span pool, so the old span is not reused) are all refused, and the owner of the next request stays live → `go tool orchestrion go test -shuffle=on -race -run='^TestStaleOwnerHandleIsRefused$' ./internal/taint/owner/...` and `scripts/otelc-test.sh -shuffle=on -race -run='^TestStaleOwnerHandleIsRefused$'` → expect the same result with both tools, no race report, and the "stale handle" counter to be 1 or more.
    Proves: a stale handle cannot write into the next owner of its slot, and a stale finish cannot close it.
13. **A detached lookup during slot reuse sees the old owner or none** — add `TestRequestSlotIndexHasNoDataRace` in `ownertest`: real tracer (`mocktracer.Start`), 2 slots, 10 000 requests through `httptrace.BeforeHandle`; a goroutine detached from each request holds its handle; a knob stops it between the load of the handle and the pin while the slot closes and is given to the next request → `go tool orchestrion go test -shuffle=on -race -run='^TestRequestSlotIndexHasNoDataRace$' ./internal/taint/owner/...` and `scripts/otelc-test.sh -shuffle=on -race -run='^TestRequestSlotIndexHasNoDataRace$'` → expect no race report, and each lookup to return the old owner or none, never the new one.
    Proves: a lookup that races with the reuse of its slot can never reach the next request.
14. **Sampled-out requests use no slot** — add `TestSampledOutRequestsUseNoSlot` in `ownertest`: 2 slots, `RequestSamplingPct` 50, span IDs given with `tracer.WithSpanID` and classed in advance with `spans.SamplingDecision`; 2 sampled-out requests are held in their handlers while 2 sampled requests arrive → `go tool orchestrion go test -shuffle=on -run='^TestSampledOutRequestsUseNoSlot$' ./internal/taint/owner/...` and `scripts/otelc-test.sh -shuffle=on -run='^TestSampledOutRequestsUseNoSlot$'` → expect the 2 sampled requests to get owners and their weak hash findings, and the sampled-out requests to have no owner, no annotation and no owner in the goroutine word.
    Proves: sampled-out requests take no owner slot and no annotation slot, so sampled requests still get both.
15. **A missing server wrapper turns taint tracking off** — in `server.go`, at `init`, a `reflect` layout check finds the fields `mu` (`sync.RWMutex`), `integration` and `spanType` (`string`) of `tracer.Span`; the check of step 11 (b) reads these 2 fields under `mu.RLock`, and for a span of type `web` with the component `net/http` (wrapper `BeforeHandle`) or `go-chi/chi.v5` (wrapper `StartRequestSpan`) whose installed bit is not set, it calls `heapranges.Trip` with a reason that names the wrapper, logs one line and adds 1 to `ServerWrapperMissing`; on a layout mismatch the check is off for the process, with one log line, and taint tracking stays on; add `BenchmarkSpanFinishWithWrapperCheck` (finish of a child span with one installed bit missing, against both bits set) → `go tool orchestrion go test -shuffle=on -race -run='^(TestMissingServerWrapper|TestTripDuringRequestsClosesOwners)' ./internal/taint/owner/...`, `scripts/otelc-test.sh -shuffle=on -race -run='^(TestMissingServerWrapper|TestTripDuringRequestsClosesOwners)'`, `go test -shuffle=on -run='^TestServerSpanLayoutCheck$' ./internal/taint/owner/` and `go tool orchestrion go test -run='^$' -bench='^BenchmarkSpanFinishWithWrapperCheck$' ./internal/taint/owner/ownertest/` → expect `TestMissingServerWrapperTurnsTaintOff` (a knob hides one installed bit; a `net/http` server span trips the gate once with one log line; a `net/http` client span and a span of another component do not; with taint tracking off nothing is read), `TestTripDuringRequestsClosesOwners` (request A has a live owner, and its handler holds a pin through a knob pause in `TaintString`; request B, whose installed bit a knob hides, finishes and trips the gate; then the server span of A finishes, and then the pin is released: `heapranges.OwnerLive` is false for the slot and generation of A, the slot is free, the busy-slot count is 0, and 100 later span finishes read no slot; with both tools) and `TestServerSpanLayoutCheck` (a fake layout turns off only the check) to pass, and the benchmark result to be written in the PR description.
    Proves: a build where a server wrapper did not apply stops taint tracking at the first server span of that integration, with one log line that names the wrapper, and the application and the weak crypto detections still work.
    Proves: the owners of other requests that were live or pinned when the gate tripped are still cleaned, with both tools.

### Stage 4 — the public API, the integration test and the PR (`feat(taint): add the test source API`)

16. **The public API uses the current owner** — implement in `taint/taint.go`: `type Origin string` with one constant for each origin kind of section 1.6 of the design; `TaintString(ctx, s, origin, name) bool` and `TaintBytes(ctx, b, origin, name) bool` (owner from the context handle, else from the goroutine word; `addSource` of step 6 with the `Immutable` kind for a string and `Exposed` for bytes; true only when the label is complete; a partial label returns false and keeps its record); `IsTaintedString(ctx, s) bool` and `IsTaintedBytes(ctx, b) bool` (true when the attribution has at least one segment of the current owner); add `TestTaintAPIUsesTheCurrentOwner`, `TestRegistryBounds` and `TestPartialLabelKeepsItsSource` in `ownertest`, and `TestTaintAPIWhenNotWoven` in `taint` → `go tool orchestrion go test -shuffle=on -race -run='^(TestTaintAPI|TestRegistryBounds|TestPartialLabelKeepsItsSource)' ./taint/ ./internal/taint/owner/...` and `scripts/otelc-test.sh -shuffle=on -race -run='^(TestTaintAPI|TestRegistryBounds|TestPartialLabelKeepsItsSource)'` → expect, in `TestPartialLabelKeepsItsSource` (2 live requests A and B; `s := strings.Clone("aaaabbbbcccc")`; A taints `s[0:8]`; B taints `s[4:12]` as "first", which overlaps the label of A, so `TaintString` returns false and the label is partial; then B taints another string as "second"): the attribution in B of `s[8:12]` names "first", never "second", and `s[4:8]` is foreign for both requests; and expect, in the other tests: true under its owner; false in the context of another live request, after the server span finished, with no owner, for a string constant (and the record budget unchanged), and for bytes changed after `TaintBytes` (snapshot compare); a request whose snapshot area could not be attached (knob) gets false for `TaintBytes` values and true for `TaintString` values; the bounds of step 6 hold with the real `Set`; every function returns false when taint tracking is off or not woven.
    Proves: the test source API reports taint only for the request that set it, and never after that request ended.
    Proves: with the real heap ranges, the copies of one owner never pass 64 KiB or 256 records, and a new source past a bound gets the unknown origin.
17. **The real integrations bind owners** — add the contrib `net/http` and chi.v5 modules (`v2.12.0`) and `github.com/go-chi/chi/v5 v5.3.0` to `_integration/otelc/go.mod`, and `_integration/otelc/owner_test.go` with `TestSampledOutRequestsUseNoSlot` (the scenario of step 14, served by `httptest.NewServer`: for each request, one handler made with `WrapHandler` of `github.com/DataDog/dd-trace-go/contrib/net/http/v2` and `WithSpanOptions(tracer.WithSpanID(id))`, and one chi router with `Middleware(WithSpanOptions(tracer.WithSpanID(id)))` of the chi.v5 contrib; one handler or router for each request, so that each span ID is used once) → `go -C _integration/otelc tool orchestrion go test -shuffle=on -run='^TestSampledOutRequestsUseNoSlot$' . ./internal/...` and `go -C _integration/otelc tool otelc go test -shuffle=on -run='^TestSampledOutRequestsUseNoSlot$' . ./internal/...` → expect the same result with both tools: sampled requests have owners and findings, sampled-out ones have neither.
    Proves: with the real `net/http` and chi integrations, sampled-out requests use no owner slot and no annotation slot.
18. **The full check passes** — run, in this order: `gofmt -l .`; `golangci-lint run ./...` (v2.15.0) in the root and in `_integration/otelc`; `go tool checklocks ./...`; `go test -shuffle=on ./...`; `go tool orchestrion go test -shuffle=on -race ./...`; `scripts/otelc-test.sh -shuffle=on -race`; the integration command of step 17 without `-run`, with both tools; the "Feature off" tests of CI with `DD_IAST_TAINT_TRACKING_ENABLED` unset; the escape diff `go build -gcflags=all=-m=2` of `github.com/DataDog/dd-trace-go/v2/instrumentation/httptrace`, woven against unwoven; the clean-room scan of `_docs/plans/heap-taint-ranges.md` ("Clean-room similarity scan (reproducible)") with the new files as inputs; and the ID scan `jj diff --from romain.marcadier/heap-taint-ranges --to @ --name-only | grep -v '^_docs/' | xargs grep -nE '\b(AC-[A-Z0-9-]+|S[0-9]{1,2}|X1|ROMAIN-[0-9]+)\b'` → expect no output from the linters and the ID scan, every test to pass, the weak hash, weak cipher and deduplication tests to be unchanged, the escape diff to be empty (or each new line to be written in the PR description with its `testing.AllocsPerRun` result), and the scan to find no copy.
19. **The draft PR has the code** — push the stage commits on `romain.marcadier/request-owner-registry` with `jj git push` (signed commits), keep `_docs/plan.md` and the draft state, and update the description of [DataDog/dd-iast-go#117](https://github.com/DataDog/dd-iast-go/pull/117) → `gh pr view 117 --repo DataDog/dd-iast-go --json isDraft,headRefOid,title,body` → expect a draft PR whose head is the last stage commit, whose title is `feat(taint): add the request owner and the origin registry`, and whose description has the criterion → test → CI job map, the sentence "No code in this PR is copied from PR #39, #52 or #58.", the scan result, the escape diff result, the benchmark of step 15 and a review guide by stage, and no Multica key and no word "design".
20. **The PR is on top of the runtime propagation PR** — when `romain.marcadier/heap-taint-propagation` has the code of its plan: `jj rebase -b @ -d romain.marcadier/heap-taint-propagation`; keep its one definition of `ddiastOwner` in `orchestrion.yml.tmpl` and `otelc.yml` and remove the definition of this PR; keep the `gdestroy` prologue and the owner and token functions of this PR next to its token code; resolve the other conflicts in `runtime_inject.go` and the drift goldens by keeping both changes; run `go generate ./internal/taint/heapranges/` and the `-update` commands of step 2; `gh pr edit 117 --repo DataDog/dd-iast-go --base romain.marcadier/heap-taint-propagation`; then run all of step 18 again, with `TestGoroutineOwnerWord` and its `TestBypassToken` → expect one `ddiastOwner` field in each tool file, tokens 1 to 8 and 9 to 10 that never take each other, and the same results as step 18 on the new base, with CI green on both tools and both Go versions.
    Proves: the owner and the registry work together with the runtime propagation hooks, with one goroutine word and one token mechanism, end to end, with both tools.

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
| `TestSetLabelResult` | `internal/taint/heapranges/heaprangestest` | woven |
| `TestSlotProtocolWithFakeBackend` | `internal/taint/owner` | unwoven, `-race` |
| `TestBusyCountCoversStartingSlots` | `internal/taint/owner` | unwoven, `-race` |
| `TestFinishDuringStartRollsBack` | `internal/taint/owner` | unwoven, `-race` |
| `TestFinishAndUnpinNeverDrop` | `internal/taint/owner` | unwoven, `-race` |
| `TestFinishPreservesOtherRequestWithSameSpanID` | `internal/taint/owner` | unwoven, `-race` |
| `TestOwnerWorkIsBounded` | `internal/taint/owner` | unwoven, `-race` |
| `TestNoAccessToAnotherOwner` | `internal/taint/owner` | unwoven, `-race` |
| `TestRecordBoundsWithFakeBackend` | `internal/taint/owner` | unwoven, `-race` |
| `TestPartialSetCannotReuseOrigin` | `internal/taint/owner` | unwoven, `-race` |
| `TestAttributionUsesOnlyTheCurrentOwner` | `internal/taint/owner` | unwoven, `-race` |
| `TestOwnerTelemetryCounters` | `internal/taint/owner` | unwoven |
| `TestServerSpanLayoutCheck` | `internal/taint/owner` | unwoven |
| `TestTripClosesClaimedOwners` | `internal/taint/owner` | unwoven, `-race` |
| `TestServerWrappersBindOneOwnerPerRequest` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestServerWrappersMatchUnwovenBehavior` | `internal/taint/owner/ownertest` | woven and unwoven |
| `TestOwnerClosesWithItsServerSpan` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestServerSpanFinishDuringOwnerStart` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestPooledSpanReuseKeepsTheNextOwner` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestStaleOwnerHandleIsRefused` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestRequestSlotIndexHasNoDataRace` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestSampledOutRequestsUseNoSlot` | `internal/taint/owner/ownertest` and `_integration/otelc` | woven |
| `TestMissingServerWrapperTurnsTaintOff` | `internal/taint/owner/ownertest` | woven |
| `TestTripDuringRequestsClosesOwners` | `internal/taint/owner/ownertest` | woven, `-race` |
| `BenchmarkSpanFinishWithWrapperCheck` | `internal/taint/owner/ownertest` | woven |
| `TestTaintAPIUsesTheCurrentOwner` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestRegistryBounds` | `internal/taint/owner/ownertest` | woven |
| `TestPartialLabelKeepsItsSource` | `internal/taint/owner/ownertest` | woven, `-race` |
| `TestTaintAPIWhenNotWoven` | `taint` | unwoven |

The commands are in the steps. The CI jobs that run them already exist:
"Unit Tests" (both tools, both Go versions), "Race" (both tools),
"Integration Tests" (both tools, both Go versions) and "Feature off". No CI
file changes: `scripts/otelc-test.sh` finds `ownertest` because its tests
import `internal/build`.

## Acceptance criteria

- [ ] A pinned accessor delays the reuse of its slot; after the reuse, a stale write and a stale close are refused (`TestStaleOwnerHandleIsRefused`, `-race`, both tools; `TestSlotProtocolWithFakeBackend`).
- [ ] A lookup from a detached goroutine during slot reuse gets the old owner or none, with no race report, over 10 000 requests with 2 slots (`TestRequestSlotIndexHasNoDataRace`, both tools).
- [ ] Distinct live spans with the same span ID never close each other's owner, and the table keeps no span after a cleanup or a rollback (`TestFinishPreservesOtherRequestWithSameSpanID`; `TestOwnerClosesWithItsServerSpan`, both tools).
- [ ] With the span pool on and one `Finish` for each span, a reused span pointer never closes the owner of a later request; with the default tracer, a repeated `Finish` closes nothing more (`TestPooledSpanReuseKeepsTheNextOwner`, `TestOwnerClosesWithItsServerSpan`, both tools).
- [ ] A finish of the server span at any point of the start of its owner leaves no live owner, and the busy-slot count is never below the number of slots that are not free (`TestBusyCountCoversStartingSlots`, `TestFinishDuringStartRollsBack`, `TestServerSpanFinishDuringOwnerStart`, both tools).
- [ ] Sampled-out requests use no owner slot and no annotation slot, and sampled requests still report, in unit and integration tests (`TestSampledOutRequestsUseNoSlot`, both tools).
- [ ] Owner copies stay under 64 KiB and 256 records; values are cut to `DD_IAST_TRUNCATION_MAX_VALUE` characters; past a bound the source gets the unknown origin; a label that published nothing uses no budget; the counters are exact (`TestRegistryBounds`, both tools; `TestRecordBoundsWithFakeBackend`).
- [ ] A label that was published, completely or partly, keeps its own source record, and `Set` keeps its `bool` contract (`TestPartialSetCannotReuseOrigin`; `TestSetLabelResult`, `TestPartialLabelKeepsItsSource` and `TestSetRespectsOwnerLiveness`, both tools).
- [ ] Owner start attaches the snapshot area right after `StartOwner`; a failed attach is counted and only `Exposed` labels of that owner become unknown (`TestSlotProtocolWithFakeBackend`, `TestTaintAPIUsesTheCurrentOwner`).
- [ ] No operation of the registry waits for a lock: pins and starts drop after 4 failed CAS tries with a counter; finishes, closes and unpins never drop, and each finished server span leads to exactly one cleanup (`TestOwnerWorkIsBounded`, `TestFinishAndUnpinNeverDrop`).
- [ ] No access reaches another owner, and attribution names only sources of the current owner (`TestNoAccessToAnotherOwner`, `TestAttributionUsesOnlyTheCurrentOwner`).
- [ ] The handle is in the request context and in the goroutine word; it is reused only for the same incoming request; the goroutine word is not inherited, is cleared when Go destroys the goroutine, and its owner bits and token byte never change each other (`TestServerWrappersBindOneOwnerPerRequest`, `TestGoroutineOwnerWord`).
- [ ] The span finish path checks `nil` first, reads no slot when no slot is busy, and runs the missing-wrapper check only while taint tracking is on (`TestOwnerClosesWithItsServerSpan`, `TestTripClosesClaimedOwners`, existing span tests).
- [ ] After a trip, a start that `StartOwner` refuses rolls back at once with no `EndOwner`; a live owner, a start that `StartOwner` accepted and a pinned access are cleaned when their server span finishes, with one `EndOwner` each; the busy-slot count drains to 0 (`TestTripClosesClaimedOwners`, `TestTripDuringRequestsClosesOwners`, both tools).
- [ ] A missing server wrapper trips taint tracking at the first server span of its integration, with one log line that names the wrapper and one counter; a client span does not; the cost of the check is in the PR description (`TestMissingServerWrapperTurnsTaintOff`, `BenchmarkSpanFinishWithWrapperCheck`).
- [ ] The wrapped dd-trace-go functions return the same results and let panics go up unchanged, woven and unwoven (`TestServerWrappersMatchUnwovenBehavior`).
- [ ] The rules of both tools have the same targets and the same prologue calls (`instrumentation/httptrace/orchestrion.yml` against `otelc.yml`, read by the Tool parity reviewer); `scripts/otelc-test.sh` runs `ownertest` with no import cycle.
- [ ] After the rebase, each tool file defines `ddiastOwner` once, and the tokens 1 to 8 and 9 to 10 do not take each other (step 20).
- [ ] Taint tracking stays off by default; the weak hash, weak cipher and deduplication tests pass unchanged.
- [ ] Code, tests, golden files and CI contain no criterion ID, stack PR name, decision or section number, or Multica key (ID scan of step 18 is empty).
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

- **Token byte of the goroutine word**, not a separate bit or field. Reason:
  the runtime propagation PR uses the same byte for its runtime hooks, so the
  stack has one bypass mechanism and keeps the design count of 2 added
  `runtime.g` fields (the goroutine word and the JSON internal-call token).
  A numbered token is taken only by its own prologue, and `enter` takes it
  before the gate check, so a trip between the wrapper and the prologue
  cannot leave it set.
- **The owner close does not depend on the gate.** Reason: a trip (for
  example the missing-wrapper check of another request) can come while
  owners are claimed, and those owners finish only once; `EndOwner` and the
  snapshot retirement work after a trip (starting conditions). Only the
  missing-wrapper check needs the gate, because its effect is a trip. The
  fast path is the busy-slot count: it is 0 when taint tracking was never
  on, and it drains to 0 after a trip.
- **Busy-slot count grows before the claim and shrinks after the free.**
  Reason: then the count is never below the number of slots that are not
  free, so the 1-load fast path of the finish observer can never skip a
  starting or live slot (the order of revision 2 could).
- **No try limit on `finish`, `close` and `unpin`; a limit of 4 on `pin`
  and `start`.** Reason: a dropped pin or start is a safe miss, but a dropped
  finish or unpin would leave a slot, its snapshot area and its count in use
  for the life of the process, because a server span finishes only once.
  The loops stay lock-free: each failed CAS means that another goroutine
  changed the state, and the closing bit stops new pins.
- **Generation + 1 at every exit from a claimed slot**, also after a refused
  `StartOwner`. Reason: one generation is then claimed only once, so a finish
  or a close that read an old state can never change a later claim of the
  same slot.
- **A finish during the start sets the closing bit on the transition state,
  and the start rolls back.** Reason: no side waits (the finish does one CAS,
  the start sees a failed CAS), and a slot whose span already finished is
  never published as live. The start stores the span identity before it
  calls `StartOwner`, and, before the wrapper returns, no other code can
  finish the server span (starting conditions), so the finish of that span
  cannot come before the identity exists.
- **The runtime says whether `Set` published a label**, and `addSource`
  gives back a record only when nothing was published. Rejected: never
  giving back a record (the 1 000 refused calls on constants would use the
  budget); reading `Ranges` after a refused `Set` (a concurrent hooked copy
  can move the label before the read, and the snapshot check of exposed
  memory can hide it); a Go-side check of the memory before `Set` (only the
  runtime classifies memory). Cost: one more return value in the runtime,
  and at most one kept record for each partial label, also when no byte got
  the origin (for example every byte was in conflict).
- **Snapshot area attached at owner start**, not at the first `Exposed`
  label. Reason: the runtime-side `Copy` and `Map` store snapshots for their
  owner with no call into Go, so a lazy attach in Go would leave their labels
  unknown; the cost is one 64 KiB area for each live owner, inside the memory
  limit, as section 3.6 of the design counts it.
- **The finish observer is registered by the owner package** into
  `internal/spans`. Reason: `owner` imports `spans` for `SamplingDecision`,
  so `spans` cannot import `owner`; and the existing `Finish` rules of both
  tools do not change.
- **Slot match by span pointer and span ID, with a scan of at most 64
  slots** at span finish, only when the busy-slot count is not 0, with no
  gate check (step 11, part (a)). Reason: the ID alone is not unique
  (`tracer.WithSpanID`), and the pointer alone is reused by the span pool;
  the pair is unique among live spans, because the tracer reuses a pointer
  only after its span finished. The pool is off by default, and its
  contract forbids any use of a span after its `Finish`: a `Finish` on a
  recycled pointer is the `Finish` of the new span, so no identity that is
  read through that pointer can tell the 2 calls apart. This plan supports
  the contract (one `Finish` for each span) and does not handle that call. Rejected: a weak pointer (it needs an
  allocation to be stored atomically), and a map from span to slot (an
  allocation and a lock in `Finish`). The strong pointer keeps the span
  object alive only while its slot is claimed; every cleanup and rollback
  clears it. The observer loads the state before the identity and CASes the
  state that it loaded, so a slot that is cleaned and given to another
  request in between is not closed.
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
| A finish of the server span races with the start of its owner, or with pins and unpins of the same request | An owner that stays live for the life of the process: its slot and its snapshot area are lost | Busy-slot count before the claim, closing bit on the transition state, rollback with `EndOwner`, no try limit on `finish`, `close` and `unpin` (steps 4 and 5); barrier and contention tests, unwoven and with both tools (steps 5 and 11) |
| Two live spans with the same span ID (for example with `tracer.WithSpanID`), or, with the span pool on, a span pointer reused for a later request | The finish of one span closes the owner of another request: a missed finding for a request that is still active | Slots match the span pointer and the span ID together (step 5); `TestFinishPreservesOtherRequestWithSameSpanID`, the shared-ID case of step 11 and `TestPooledSpanReuseKeepsTheNextOwner` |
| An application turns on the span pool and calls `Finish` again on a span pointer that the tracer already recycled | That call finishes the new span itself (dd-trace-go behavior), so the owner of the new request closes early: missed findings for that request, never a wrong source | Outside the documented pool contract (`span_pool.go:10-16`); the pool is off by default; not handled and not tested by this plan |
| The table keeps a span after its owner ended | The span object stays reachable | Every cleanup and rollback clears the span identity; step 5 checks it after each one |
| A rename of `integration`, `spanType` or `mu` in a later dd-trace-go | The missing-wrapper check cannot run | Layout check at init disables only the check with one log line (step 15); the test with a fake layout proves it |
| A service that uses only `net/http` or only chi, with taint tracking on | The installed bit of the other wrapper is never set, so every finished span (database, client, internal) pays one read lock and 2 string compares for the life of the process | The check needs `heapranges.Enabled()`, so its cost is 0 when taint tracking is off or tripped; `BenchmarkSpanFinishWithWrapperCheck` gives the number in the PR description (no gate, decision 9 of the design) |
| A stale handle reaches the next request of its slot | A report with another user's data | Generation in every pin and close, pin blocks cleanup, transition bit during start and cleanup (steps 4, 12 and 13), `-race` with forced interleavings |
| The goroutine word leaks to a reused or child goroutine, or a token takes the wrong prologue | Attribution to the wrong request, or a wrapper that runs twice | Cleared in `gdestroy`, not copied by `newproc1`, written for every request, also sampled-out; numbered tokens taken only by their own prologue (steps 1, 3 and 10) |
| The runtime propagation PR changes its goroutine word before the rebase | 2 fields, or 2 token meanings | The starting condition check before step 20, and the rebase rules of step 20 |
| An analysis panic in a wrapper | Host breakage | Only the code after the original call runs under `heapranges.Recover`; the original call has no `recover` (step 10) |
| An import cycle in the otelc test run | The otelc unit tests cannot build | Woven tests only in `ownertest`; the declaration file has no import; step 10 checks the otelc run |
| A partial label, or a refused `Exposed` label after its snapshot copy | A kept record with few or no bytes of its origin; snapshot-area bytes that are not given back | Both stay inside the bounds of the owner (256 records, 64 KiB of copies, 64 KiB of snapshots) and end with the owner; the effect is fewer labels later, never a wrong source (steps 6 and 8) |
| No free snapshot area at owner start | `Exposed` labels of that request are unknown (missed findings, never wrong ones) | Counted as "no snapshot area" (step 8); the area count is bounded by the slot count |
| Conflicts at the rebase onto the runtime propagation PR | Broken generated files or goldens | Step 20 keeps one field definition, regenerates, and runs the full check again |
| Escape of the wrapper arguments through the `go:linkname` call | More allocations in the server path: a call to a declaration with no Go body makes every pointer argument escape, and the runtime propagation PR measured that a wrapper that calls its original and returns the result makes escape analysis treat the function as recursive, so parameters that reach the result escape | The escape diff of step 18, with the measured-delta rule of section 1.5.3 of the design, written with its measured cost in the PR description |
| A trip while owners are claimed | Slots, source records and snapshot areas in use for the life of the process | The owner close has no gate check; tests with a live owner, a start in flight and a pinned access in flight (steps 11 and 15) |
| A recovered panic inside the slot code itself | A slot can stay in the transition state, and the busy-slot count stays above 0, so each span finish scans the slots (at most 64 loads) | The gate trips (the Tripped state keeps its memory, section 1.9 of the design); the memory stays bounded by the table size |

## Safe stop and recovery

**Invariants at every stop.** Taint tracking is off by default; the weak
crypto tests pass; no commit is pushed with a failing local test; each stage
is one commit that builds and passes its tests; the PR stays a draft.

**Checkpoint and recovery for each stage.**

- Stage 1 checkpoint: the commit of step 3, with both tools green on
  `./internal/taint/heapranges/...`. Recovery: when the `gdestroy` rule does
  not apply with one tool, stop and report the tool output to the Delivery
  Lead (a missing primitive is a design change), then `jj abandon` the stage
  commit.
- Stage 2 checkpoint: the commit of step 8, unwoven tests green with `-race`,
  including the barrier and contention tests of step 5, and the woven
  heap-ranges tests of step 6 green with both tools. Recovery: the stage
  touches new files, the telemetry package, and the `Set` result in
  `internal/taint/heapranges`; `jj restore` of a file goes back to the stage
  1 state. When a test of step 5 finds an interleaving that the
  protocol does not cover, stop and send the plan back: do not add a wait, a
  lock, or a try limit to `finish`, `close` or `unpin`.
- Stage 3 checkpoint: the commit of step 15, both tools green. Recovery: when
  the existing span tests fail after step 9, revert step 9 alone and fix the
  observer before the wrappers. When a wrapper rule does not apply with one
  tool, or otelc reports an import cycle, stop: do not ship a rule for one
  tool only, and do not move a woven test back into `internal/taint/owner`.
- Stage 4 checkpoint: the commit of step 17 and the green full check of
  step 18. Recovery: the integration module change is separate, so
  `jj restore _integration/otelc` goes back to stage 3.

**When to stop and send back to design.** Stop and report to the Delivery
Lead when a fact changes the scope, the behavior or a risk: for example when
`StartOwner` cannot be called with the gate Armed in a test that needs it,
when a wrapped function signature differs in a supported dd-trace-go version,
when dd-trace-go gives the server span or its finish to other code before the
wrapped function returns, when the benchmark of step 15 shows that the
span-field check costs more than the span finish itself, or when the escape
diff shows a new escape that cannot be measured.

**Last reversible point.** Everything is reversible until the stack merges:
the PR is a draft, and its commits can be changed with `jj` before Romain
approves it. After a push, forward recovery is a new commit on the same
branch, never a force push of a reviewed commit without telling the reviewers.

**Resume.** Read `jj log -r 'romain.marcadier/heap-taint-ranges..@'`, find the
last stage commit, and start at the first step of the next stage.
