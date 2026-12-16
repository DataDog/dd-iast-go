# Count every dropped label in the taint store

## Summary

- **Outcome:** each write path of the taint store adds 1 to the drop count each time it loses labels because it has no free range record or no processor. Today only 2 of the 7 write paths do this.
- **Decision:** 2 small shared functions in `internal/taint/heapranges/runtime_inject.go` hold the count. Each write path calls them. No object gets a different state than before.
- **Main risk:** a count that runs 2 times for 1 loss. Each failure branch calls exactly 1 of the 2 functions, and the tests assert an increase of exactly 1.
- **Size:** 1 runtime file (about 60 changed lines), the generated `orchestrion.yml`, and tests.

## Problem

The taint store counts the labels that it drops. The heartbeat reports the count as `taint.dropped{reason:budget}`. It tells Datadog when taint is lost because of the memory limit (`DD_IAST_TAINT_MEMORY_LIMIT`).

A write path drops labels in 2 cases, and most paths count nothing:

| Write path | Cause 1: no free range record | Cause 2: no processor |
|---|---|---|
| `Set` | counted | not counted |
| `Mark` | counted | counted |
| `Clear` | not counted | not counted |
| `Copy` | not counted | not counted |
| `ApplyRanges` | not counted | not counted |
| `Map` | not counted | not counted |
| Rune conversions (`ddiastMapRunes`) | uses the publish step of `Map` | not counted |

Cause 1 is realistic: it occurs when the taint memory is at its limit. Cause 2 needs more than 1024 processors or a store that is not initialized. It is fixed only so that all the write paths are the same.

`Set` also has a branch that cannot run: after a failed `ddiastBuildWriteChain`, the `else` that adds to `ddiastNoPDrop` needs a processor ID of 1024 or more, and `ddiastEnter` never returns one.

## Decisions

### 1. What 1 count means

The count increases by 1 for each write operation that loses labels. It is not a count of ranges or bytes.

Reason: `Set` and `Mark` already count this way, and the telemetry is a signal ("taint is lost"), not a measure.

### 2. Cause 1: one function, `ddiastCountDrop(processor)`

```go
//go:nosplit
func ddiastCountDrop(processor uint32) {
	if processor < ddiastSlabCount {
		state := &ddiastRetireState[processor]
		state.dropped.Store(state.dropped.Load() + 1)
		return
	}
	ddiastNoPDrop.Add(1)
}
```

Each of the 6 branches `if !ok` after `ddiastBuildWriteChain` calls it 1 time: `Set`, `Mark`, `Clear`, `Copy`, `ApplyRanges` (`ddiastApplySlow`) and `Map` (`ddiastMapPublish`, which the rune conversions also use).

- A failure of `ddiastBuildWriteChain` always means that at least 1 range had no record. The function allocates nothing when there are 0 ranges, so it cannot fail in that case. So "the build failed" is the same fact as "labels are lost", and no other test is necessary.
- The per-processor counter stays a plain load and store: the caller holds its thread on the processor. The counter for no processor uses an atomic add, because many threads can be in this state together.
- The `else` branch of `Set` goes away as a call site. Its logic is now in the shared function, where the 2 branches can be read together. This is better than a deletion: the function stays correct if a later caller has no processor.

Option not selected: a count inside `ddiastBuildWriteChain`. `Set` does not always poison after a failure, and the count would be hidden in a function whose name does not say it. A call at each site is 1 line and is visible.

### 3. Cause 2: one function, `ddiastPoisonNoProcessor(span, index, knobs)`

```go
//go:nosplit
func ddiastPoisonNoProcessor(span *mspan, index, knobs uint32) {
	if old, ok := ddiastPoisonEntry(span, index); ok && ddiastRecordEntry(old) {
		ddiastNoPDrop.Add(1)
		ddiastRetireWriter(ddiastSlabCount, old, ddiastRetireRecord, knobs)
	}
}
```

This is the code that `Mark` has today. It replaces `ddiastPoisonAndRetire(span, index, ddiastSlabCount, knobs)` in the 7 branches `if mp == nil`: `Set`, `Clear`, `Copy`, `ApplyRanges`, `Map`, the 2 branches of the rune conversions, and the inline code of `Mark`.

- The count increases only when the poison step removes a live range record, that is, when the object had labels. This is the rule of `Mark`.
- `Set`, `Clear` and `Mark` keep their test `if the object has a record` before the call. `Copy`, `ApplyRanges`, `Map` and the rune conversions keep their unconditional poison. So the same objects are poisoned as before.

**Not counted: an object with no label.** With no processor, `Copy`, `ApplyRanges`, `Map` and the rune conversions poison a destination that has no label. The labels of the source do not reach it, and nothing is counted. Reason: with no processor the code cannot read the source labels, so it cannot know if something is lost. A count for each such call would count operations on data with no taint. The cause is not realistic, so a more exact count is not worth new code. For the rune conversions, the destination is always new memory, so their count is always 0 for this cause; they use the shared function only to stay the same as the other paths.

### 4. Causes that stay without a count

"4 lost publish attempts" and "more than 64 ranges" count nothing in all the write paths, as today. Reason: they are not caused by the memory limit, and the telemetry has no reason other than `budget` for them. A new reason is a separate decision.

Cause 2 is reported with the reason `budget`, as `Mark` does today. Reason: no new telemetry tag for a case that is not realistic.

### 5. Test control for cause 2

`Mark` has a test knob, `ddiastKnobMarkNoEntry`, that makes `Mark` act as if `ddiastEnter` gave no processor. It becomes `ddiastKnobWriteNoEntry` and applies to all the write paths, through 1 function that each write path calls in place of `ddiastEnter`:

```go
//go:nosplit
func ddiastEnterWriter(knobs uint32) (*m, uint32) {
	mp, processor := ddiastEnter()
	if mp != nil && knobs&ddiastKnobWriteNoEntry != 0 {
		ddiastLeave(mp, processor)
		mp = nil
	}
	return mp, processor
}
```

- Reason for 1 knob: the knob word has 32 bits and 21 are used. 6 more knobs for the same effect are not necessary.
- Reason for a knob in the write paths and not in `ddiastEnter`: `ddiastEnter` is also on the read path, and it does not load the knob word. The write paths already have the knob word in a register, so the cost is 1 test of a bit.
- The read paths do not change.
- The Go-side knob `MarkNoEntry` gets the name `WriteNoEntry`. The existing `Mark` test changes only this name; its assertions stay.

### 6. Documentation of the count

The comment of `heapranges.DroppedWrites` says that it counts records that had "no room to retire". This is wrong. New text: the number of write operations that lost labels because the store had no free range record or the thread had no processor.

## Constraints

- **Feature off:** each write path returns at its gate before `ddiastEnterWriter`. No new code runs, nothing is counted, nothing is allocated.
- **Success path:** the only new work is 1 bit test after `ddiastEnter`. The counts run only in failure branches.
- **Runtime rules:** the 3 new functions are `//go:nosplit`, call only `nosplit` functions, and allocate nothing. The existing checks of the woven runtime (stack depth, code generation tests) must pass.
- **Isolation:** no change to the poison state of an object, to the retire queues, or to the public API of `heapranges`.
- **Generated files:** `orchestrion.yml` is generated again with `go generate ./internal/taint/heapranges`. The lists of knob names in the tests follow the new knob name.
- **Compatibility:** Go 1.26 and Go 1.27, Orchestrion and otelc. No per-version code.
- **Rollout and recovery:** the feature stays off by default. The change is a count only, so a revert of the commit is the recovery.

## Acceptance criteria

| # | Criterion | Check |
|---|---|---|
| 1 | For each of `Clear`, `Copy`, `ApplyRanges` and `Map`: with no free range record, an operation that must write at least 1 range on a labeled object poisons it and the drop count increases by exactly 1. | Unit test in the test program of `heaprangestest` (new scenario "drops"), with Orchestrion and otelc. Records are used up as in the `Mark` failure test. |
| 2 | For each of `Set`, `Clear`, `Copy`, `ApplyRanges` and `Map`: with the no-processor knob, an operation on a labeled object poisons it and the drop count increases by exactly 1. | Same scenario. |
| 3 | With the no-processor knob, `Copy`, `ApplyRanges`, `Map` and a rune conversion on a destination with no label count 0. | Same scenario. |
| 4 | No inline count is left: `ddiastNoPDrop` and `.dropped` are written only in the 2 shared functions. | Code generation test that reads `runtime_inject.go` (as the existing knob checks do). |
| 5 | The counts of `Set` and `Mark` do not change. | The existing `Set` and `Mark` tests and the telemetry counter test pass. Only the knob name changes in the `Mark` test. |
| 6 | With taint tracking off, the operations count nothing and allocate nothing. | The existing "feature off" tests pass, and the "drops" scenario asserts a count of 0 with the gate closed. |
| 7 | The 2 failure causes with no count (4 lost publish attempts, more than 64 ranges) still count 0. | The existing `Mark` failure test, plus 1 row for `Copy` in the "drops" scenario. |
| 8 | The generated `orchestrion.yml` is current. | `go generate ./internal/taint/heapranges` gives no difference. |
