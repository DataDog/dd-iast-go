# Plan: benchmark report for taint tracking

## Outcome

This plan delivers the design (`_docs/design.md`) in 2 pushes to this PR:

1. **Push 1, the code:** the runner modes and groups, the batch method for tainted workloads, the 6 new workloads, the build suite, and the CI workflow that makes the numbers.
2. **Push 2, the report:** the raw outputs of that workflow, and the report that is written from them.

The 2 pushes are necessary because the numbers come from CI: the workflow must run on the code before the report can be written. Push 2 changes no code, so the numbers stay true for the head of the PR. Push 2 also starts the workflow a second time; this second run is the proof that the numbers can be measured again.

**Main risk:** the waits of the batch method make a job of the report workflow longer than its 45-minute limit. Step 9 gives the measure to take in this case.

## Facts from the code that the plan uses

- One runtime worker adds taint memory and takes back the memory of dead labels: 1 batch of 1 024 records each 10 ms (`internal/taint/heapranges/worker.go`, `reclaim.go`).
- `heapranges.ReadMemoryStats()` gives `PendingBytes` (dead labels that the worker did not take back yet) and the `Lost` counters. The benchmark module can call it.
- The SQL sink reads the ranges of a query with `owner.Attribute` (`internal/taint/owner/api.go`). `SnapshotCheck` calls this function.
- The runner starts 2 validation tests before it measures: `TestControlVariant` and `TestWovenVariant`.
- The job `Benchmarks` of `ci.yml` is in the `needs` list of `Green CI`. Its name must not change.
- `scripts/otelc-test.sh` accepts flags only, and it selects the packages itself.
- `benchstat` prints the paths of its input files in `comparison.txt`.
- A CI runner has about 14 GB of free disk space.

## Push 1: the code

Each step is 1 commit. All paths are below `benchmarks/overhead`, except where the step says so.

### Step 1. Runner: the flag `-taint`

- `-taint=off|on|sampled-out` (default `off`). An unknown value is an error.
- One function gives the environment of a mode, for the validation and for each sample, for the control and for the woven variant. `on` adds `DD_IAST_TAINT_TRACKING_ENABLED=true`; `sampled-out` also sets `DD_IAST_REQUEST_SAMPLING=0`. Each process also gets the tool, the variant and the mode, so that a workload knows what the runner expects.
- `metadata.txt` gets the lines `taint`, `group`, `suite`, `cpu_model` and `os_version`.
- The runner starts `benchstat` in the output directory, with relative file names, so `comparison.txt` has no absolute path.
- Unit tests: the flag values, the default, and the environment of each mode.

### Step 2. A workload never skips, and an "on" run proves that it is on

- `TestWovenVariant` fails when the mode is `on` or `sampled-out` and `heapranges.Enabled()` is false.
- The helper `labelInput` labels the input of a workload. In a woven process in mode `on`, it fails the benchmark when the input has no label after the call. In all other processes, it does nothing.
- `SmallStringBytes/tainted` uses the helper and does not skip. `RuntimeLoweringsCounted` does not skip; its inputs stay clean, because it measures the count and not the propagation.
- `RuntimeLowerings` gets a second group of sub-benchmarks with a labelled input.

### Step 3. The batch method

- One helper runs the timed loop of a workload in batches, in mode `on`:
  - The workload gives the number of labels that 1 iteration makes. The helper ends a batch before the labels of the batch are more than half of what the runtime holds between 2 passes of its worker.
  - Between 2 batches, with the timer stopped: sleep 10 ms; then, in the woven variant, wait until `PendingBytes` is 0 (at most 5 seconds, then the benchmark fails).
  - At the end: the workload reports `taint-drops/op` and `taint-lost-bytes/op`, and it fails when one of them is not 0.
- Each workload that makes labels uses the helper: the new workloads of the group `steady`, and `HTTPRequestSources`, `ReadAll`, `Fmt`, `StringsAndBytes`, `SmallStringBytes`, `RuntimeLowerings` (labelled input), `HTTPRoundTrip`.
- In mode `off` and in mode `sampled-out`, the helper is a plain loop.
- Runner flag `-group=steady|memory|burst` (default `steady`), used in mode `on`. A group selects its workloads and its default `-benchtime` (`5000x`, `50x`, `10000x`). An explicit `-bench` or `-benchtime` has priority. Mode `sampled-out` selects the request workloads by default. Unit tests of the selection.
- Root module, `internal/taint/heapranges/heaprangestest/bench_test.go`: the state `live_tainted` of `BenchmarkRuntimeLowerings` runs in batches too. Between 2 batches, with the timer stopped, it forces a pass of the worker with the test control `knobs.ReclaimRound`. It fails when lost taint memory grows.

### Step 4. The 6 new workloads

In `overhead_test.go`, with a `database/sql` driver that does nothing, defined in the test file.

| Workload | Group | Sub-benchmarks | Timed part of one iteration |
|---|---|---|---|
| `TracedRequest` | steady | 1 | A handler wrapped with `httptrace.WrapHandler` reads a query parameter, a form value and a header, builds a query with a concatenation and `fmt.Sprintf`, and runs it. Called directly, no network. |
| `SQLSink` | steady | `clean`, `parts-1`, `parts-10`, `parts-64` | In a traced request, 1 query with N parts from N request values. |
| `SnapshotCheck` | steady | `4KiB`, `64KiB` | In a traced request, a labelled buffer that the application can write is read with `owner.Attribute`. |
| `FullGC` | memory | `tainted-0`, `tainted-25` | One `runtime.GC()` with 100 000 live objects of 64 bytes. The objects and their labels are made one time before the loop, in batches. |
| `AllocationChurn` | memory | `tainted-0`, `tainted-25` | Drop 1 024 objects of 64 bytes and call `runtime.GC()`. The objects and their labels are made before, with the timer stopped. |
| `TaintBurst` | burst | 1 | The request of `TracedRequest`, with no batch and no wait. Metrics: `findings/op`, `taint-drops/op`, `taint-lost-bytes/op`. It does not fail when labels are dropped. |

`TracedRequest` also reports the number of labels of 1 request (`taint-labels/op`). The report uses it for the rate of requests that one process can sustain.

A new test `TestTaintedWorkloads` runs with the validation of the woven variant:

- Mode `on`: 1 iteration of `TracedRequest` and of `SQLSink/parts-10`. It fails when the request reports no SQL injection, or when the finding does not have the expected number of tainted parts.
- Mode `sampled-out`: 1 iteration of `TracedRequest`. It fails when the request reports a finding.

Reason: without this test, a workload that taints nothing gives a good number.

If 100 000 live objects with 25 000 labels do not fit in the taint memory limit, reduce the 2 numbers by the same factor, and write the values in the README.

### Step 5. Runner: the suite `-suite=build`

- `-suite=overhead|build` (default `overhead`) and `-builds=N` (default 3).
- For each of the 3 variants (plain `go test -c`, control, woven), N builds. Each build has a new empty `GOCACHE` in a temporary directory, removed after the build. The runner stops before a build when the free space is below 5 GB.
- Each build writes 1 line in the Go benchmark format: wall time (`ns/op`), CPU time, `peak-rss-bytes` (from `ProcessState.SysUsage()`, converted to bytes) and `binary-bytes`.
- Output files: `plain.txt`, `control.txt`, `iast.txt`, `comparison.txt` (`benchstat`), `metadata.txt`.
- Unit tests: the flag values, and the conversion of the peak memory to bytes for linux and for darwin.

### Step 6. CI

- `.github/workflows/ci.yml`, job `Benchmarks`: 5 runs of the runner at smoke length, in 5 steps: mode `off`; mode `on` with each group; mode `sampled-out`. 2 samples; `-benchtime=100ms` for the 2 modes with timed samples, and a small fixed count for the 3 groups. The job name and the matrix do not change. The time limit goes from 20 to 30 minutes.
- New file `.github/workflows/benchmark-report.yml`:
  - Trigger: `pull_request`, with `paths`: `benchmarks/**`, `_docs/benchmarks/**`, `internal/taint/heapranges/heaprangestest/bench_test.go`, and the workflow file.
  - Matrix: 2 tools x 7 suites (`overhead-off`, `overhead-on-steady`, `overhead-on-memory`, `overhead-on-burst`, `overhead-sampled-out`, `micro`, `build`). Go `stable`. `ubuntu-latest`. 45 minutes for each job.
  - The `overhead-*` jobs use the defaults of the runner for their mode and group.
  - The `micro` job runs the command of the design for its tool, and writes `results.txt` and `metadata.txt`.
  - Each job uploads its output directory as the artifact `benchmark-report-<tool>-<suite>`, kept 30 days.
  - Same rules as `ci.yml`: `permissions: contents: read`, actions pinned by commit, 1 run for each PR at a time.

### Step 7. README of the benchmark module

The new flags, the 3 modes, the 3 groups and the reason for the batches, the build suite, the new workloads, and the 2 commands of the micro benchmarks.

### Checks before push 1

| Check | Command |
|---|---|
| Format and lint | `gofmt -l`; `golangci-lint run ./...` in `benchmarks/overhead` (v2.15.0) |
| Unit tests | `go -C benchmarks/overhead test -shuffle=on ./...` |
| Each mode and group, each tool (smoke) | The 5 runner commands of the CI job, for each tool: 10 runs, one at a time, each one ends with a `comparison.txt` |
| No dropped label | In the `iast.txt` of the 2 groups `steady` and `memory`: each `taint-drops/op` and each `taint-lost-bytes/op` is 0 |
| The burst shows the limit | In the `iast.txt` of the group `burst`: `findings/op` is below 1 |
| Build suite (smoke) | `go -C benchmarks/overhead run ./runner -tool=orchestrion -suite=build -builds=1`. CI proves otelc. |
| Micro benchmarks (smoke) | The 4 commands of the design (2 for each tool) with `-benchtime=100x -count=1` |
| Root module | `go build ./...`, `go tool checklocks ./...` |

Push 1 keeps the PR in draft, and keeps `_docs/design.md` and `_docs/plan.md`.

## Between the pushes: the workflow runs

Step 8. The squad leader reads the result of the report workflow for the head of push 1 (about 45 minutes after the push). All 14 jobs must pass.

Step 9. If a job fails or reaches its time limit, the fix goes into push 1 again before any report is written:

- A workload that fails in 1 mode or with 1 tool is a defect of push 1. A workload that fails because a label was dropped on the CI runner needs smaller batches, not a tolerance.
- A job that is too long: reduce the fixed number of iterations of its group (not the 10 samples), and write the value in the report.

## Push 2: the report

### Step 10. The raw outputs

- Download the 14 artifacts of the passed run (`gh run download <run-id>`).
- Commit them as `_docs/benchmarks/taint-tracking-v0/linux-amd64-ci/<tool>/<suite>/`.
- `.gitattributes`: `_docs/benchmarks/taint-tracking-v0/** linguist-generated=true`.

### Step 11. The report `_docs/benchmarks/taint-tracking-v0.md`

In the order of the design: summary, how to read the numbers, results, limits, how to measure again.

- One result section for each row of the design table "Where each number of the report comes from".
- Each number is copied from a raw file, with its `benchstat` interval and the path of the file. A difference that `benchstat` does not mark as significant is "no measurable difference".
- The section about the rate of labels gives: the rate of the worker, the labels of 1 request, the rate of requests that follows, and the result of `TaintBurst` (what a process does above the rate).
- The size of the goroutine structure comes from the log of `TestGoroutineStructureKeepsItsAllocationClass`, run with each tool.
- The section "how to measure again" gives the run ID of the workflow, the measured commit, each command with its environment, and how to run the commands on a local machine.

### Step 12. Leave draft

- Delete `_docs/design.md` and `_docs/plan.md`.
- Write the PR description: why, then what; where the artifact of each criterion is, in plain words; the clean-room sentence and the result of the similarity scan.
- Mark the PR as ready.

### Checks before push 2

| Check | Command |
|---|---|
| No private data in the files | `grep -rniE "$(hostname)|$USER|/Users/|/home/" _docs/benchmarks` prints nothing |
| Each raw file of the tree is named in the report | A list of the files, compared with the paths in the report |
| Push 2 changes no code | `jj diff --stat` between the 2 pushes shows only `_docs/`, `.gitattributes` |

## After push 2

Step 13. Push 2 changes `_docs/benchmarks/**`, so the report workflow runs a second time. The Reviewer compares 1 job of this second run with the committed files of the same job.

Step 14. One review by the Reviewer, then one fix round. The 2 subjects of the review: the method of the measurements, and the report against its raw files.

## Acceptance criteria and their checks

The numbers are the numbers of the criteria table of the design.

| # | Criterion | Check | Where |
|---|---|---|---|
| 1 | One result for each row of the source table, for each tool | The Reviewer reads the report against the table | Step 11, review |
| 2 | Each number is in the raw file that the report names | The Reviewer checks 10 numbers that it selects | Review |
| 3 | Binary size, build time and peak memory of the 3 builds, for each tool | The report section, and the files of the `build` suite | Steps 5, 10, 11 |
| 4 | A second run gives numbers in the same range | 1 job of the second workflow run, compared with the committed files: in the interval, or within 20 % | Step 13 |
| 5 | An "on" run proves that taint tracking works | `TestWovenVariant` and `TestTaintedWorkloads` in the validation; unit test of the environment of each mode | Steps 1, 2, 4 |
| 6 | Control and woven give the same benchmark names in each mode and group | The job `Benchmarks` of `ci.yml`, for each tool | Step 6 |
| 7 | The new flags reject an unknown value; the defaults give today's behaviour | Unit tests of the runner | Steps 1, 3, 5 |
| 8 | The build suite writes bytes and nanoseconds on linux and on darwin | Unit test of the conversion; the raw files of the `build` suite | Step 5 |
| 9 | No host name, user name or home path in a committed file | The `grep` of the checks before push 2, in the PR description | Steps 1, 12 |
| 10 | The existing tests and the required checks pass | CI on the head of push 2 | After push 2 |
| 11 | No tainted number comes from a run that dropped a label | The workload fails in this case; the 2 metrics are 0 in the raw files | Step 3, checks before push 1 |

## What this plan does not do

- No change of product code. A cost that looks too large is a line in the report, and a follow-up issue.
- No measurement on a developer machine.
- No performance gate.
