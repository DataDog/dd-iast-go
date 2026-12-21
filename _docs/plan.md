# Plan: benchmark report for taint tracking

## Outcome

This plan delivers the approved design (`_docs/design.md`) in 2 pushes to this PR:

1. **Push 1, the code:** the runner modes, the 5 new workloads, the build suite, and the CI workflow that makes the numbers.
2. **Push 2, the report:** the raw outputs of that workflow, and the report that is written from them.

The 2 pushes are necessary because the numbers come from CI: the workflow must run on the code before the report can be written. Push 2 changes no code, so the numbers stay true for the head of the PR. Push 2 also starts the workflow a second time; this second run is the proof that the numbers can be measured again.

**Main risk:** a job of the report workflow is longer than its 45-minute limit. Step 8 gives the measure to take in this case.

## Facts from the code that the plan uses

- The SQL sink reads the ranges of a query with `owner.Attribute` (`internal/taint/owner/api.go`). `SnapshotCheck` calls this function.
- 2 workloads skip when the build has no taint tracking: `RuntimeLoweringsCounted`, and `SmallStringBytes/tainted`.
- The runner already starts 2 validation tests before it measures: `TestControlVariant` and `TestWovenVariant`.
- The job `Benchmarks` of `ci.yml` is in the `needs` list of `Green CI`. Its name must not change.
- `scripts/otelc-test.sh` accepts flags only, and it selects the packages itself.
- A CI runner has about 14 GB of free disk space.

## Push 1: the code

Each step is 1 commit. All paths are below `benchmarks/overhead`, except where the step says so.

### Step 1. Runner: the flag `-taint`

- Add `-taint=off|on|sampled-out` (default `off`). An unknown value is an error.
- One function gives the environment of a mode. The validation and each sample use it, for the control and for the woven variant:
  - `off`: today's environment.
  - `on`: adds `DD_IAST_TAINT_TRACKING_ENABLED=true`.
  - `sampled-out`: the same, with `DD_IAST_REQUEST_SAMPLING=0`.
- The runner gives the mode to the validation tests in `DD_IAST_BENCH_TAINT`.
- `metadata.txt` gets the lines `taint`, `suite`, `cpu_model` and `os_version`.
- Unit tests: the flag values, the default, and the environment of each mode.

### Step 2. A workload never skips, and an "on" run proves that it is on

- `TestWovenVariant` fails when the mode is `on` or `sampled-out` and `heapranges.Enabled()` is false.
- One helper labels the input of a workload. In a woven process with taint tracking on, it fails the benchmark when the input has no label after the call. In all other processes, it does nothing.
- `RuntimeLoweringsCounted` and `SmallStringBytes/tainted` use the helper and do not skip. In the control, they run the same operations on the same bytes.
- `RuntimeLowerings` gets a second group of sub-benchmarks with a labelled input.
- Each workload with a labelled input reports `taint-drops/op` (the helper `reportTaintDrops` exists).

### Step 3. The 5 new workloads

In `overhead_test.go`, with a `database/sql` driver that does nothing, defined in the test file.

| Workload | Sub-benchmarks | One iteration |
|---|---|---|
| `TracedRequest` | 1 | A handler wrapped with `httptrace.WrapHandler` reads a query parameter, a form value and a header, builds a query with a concatenation and `fmt.Sprintf`, and runs it. Called directly, no network. |
| `SQLSink` | `clean`, `parts-1`, `parts-10`, `parts-64` | In a traced request, 1 query with N parts from N request values. |
| `AllocationChurn` | `tainted-0`, `tainted-25` | Allocates 4 096 objects of 64 bytes, labels the share, drops them. |
| `FullGC` | `tainted-0`, `tainted-25` | Drops the set of the iteration before, allocates and labels 100 000 objects of 64 bytes, calls `runtime.GC()`. Only this call is timed. |
| `SnapshotCheck` | `4KiB`, `64KiB` | In a traced request, a labelled buffer that the application can write is read with `owner.Attribute`. |

A new test `TestTaintedWorkloads` runs with the validation when the mode is `on`. It runs 1 iteration of `TracedRequest` and of `SQLSink/parts-10`, and it fails when the request reports no SQL injection, or when the finding does not have the expected number of tainted parts. Reason: without this test, a workload that taints nothing gives a good number.

### Step 4. Runner: the suite `-suite=build`

- Add `-suite=overhead|build` (default `overhead`) and `-builds=N` (default 3).
- For each of the 3 variants (plain `go test -c`, control, woven), N builds. Each build has a new empty `GOCACHE` in a temporary directory, removed after the build. The runner stops before a build when the free space is below 5 GB.
- Each build writes 1 line in the Go benchmark format: wall time (`ns/op`), CPU time, `peak-rss-bytes` (from `ProcessState.SysUsage()`, converted to bytes) and `binary-bytes`.
- Output files: `plain.txt`, `control.txt`, `iast.txt`, `comparison.txt` (`benchstat`), `metadata.txt`.
- Unit tests: the flag values, and the conversion of the peak memory to bytes for linux and for darwin.

### Step 5. CI

- `.github/workflows/ci.yml`, job `Benchmarks`: the job runs the runner 3 times at smoke length (`-count=2 -benchtime=100ms`), 1 time for each mode, in 3 steps. The job name and the matrix do not change. The time limit goes from 20 to 30 minutes.
- New file `.github/workflows/benchmark-report.yml`:
  - Trigger: `pull_request`, with `paths`: `benchmarks/**`, `_docs/benchmarks/**`, `internal/taint/heapranges/heaprangestest/bench_test.go`, and the workflow file.
  - Matrix: 2 tools x 5 suites (`overhead-off`, `overhead-on`, `overhead-sampled-out`, `micro`, `build`). Go `stable`. `ubuntu-latest`. 45 minutes for each job.
  - The `overhead-*` jobs use the defaults of the runner. `overhead-sampled-out` selects the request workloads with `-bench`.
  - The `micro` job runs the command of the design for its tool, and writes `results.txt` and `metadata.txt`.
  - Each job uploads its output directory as the artifact `benchmark-report-<tool>-<suite>`, kept 30 days.
  - Same rules as `ci.yml`: `permissions: contents: read`, actions pinned by commit, 1 run for each PR at a time.

### Step 6. README of the benchmark module

The new flags, the 3 modes, the build suite, the new workloads, and the 2 commands of the micro benchmarks.

### Checks before push 1

| Check | Command |
|---|---|
| Format and lint | `gofmt -l`; `golangci-lint run ./...` in `benchmarks/overhead` (v2.15.0) |
| Unit tests | `go -C benchmarks/overhead test -shuffle=on ./...` |
| Each mode, each tool (smoke) | `go -C benchmarks/overhead run ./runner -tool=<tool> -taint=<mode> -count=2 -benchtime=100ms`: 6 runs, each one ends with a `comparison.txt` |
| Build suite (smoke) | `go -C benchmarks/overhead run ./runner -tool=orchestrion -suite=build -builds=1`. CI proves otelc. |
| Micro benchmarks (smoke) | The 2 commands of the design with `-benchtime=1x -count=1` |
| Root module | `go build ./...`, `go vet ./...`, `go tool checklocks ./...` |

Push 1 keeps the PR in draft, and keeps `_docs/design.md` and `_docs/plan.md`.

## Between the pushes: the workflow runs

Step 7. The squad leader reads the result of the report workflow for the head of push 1 (about 45 minutes after the push). All 10 jobs must pass.

Step 8. If a job fails or reaches its time limit, the fix goes into push 1 again before any report is written:

- A workload that fails in 1 mode or with 1 tool is a defect of push 1.
- A job that is too long: reduce the run with `-benchtime` for that suite (not `-count`: 10 samples give the confidence interval), and write the value in the report.

## Push 2: the report

### Step 9. The raw outputs

- Download the 10 artifacts of the passed run (`gh run download <run-id>`).
- Commit them as `_docs/benchmarks/taint-tracking-v0/linux-amd64-ci/<tool>/<suite>/`.
- `.gitattributes`: `_docs/benchmarks/taint-tracking-v0/** linguist-generated=true`.

### Step 10. The report `_docs/benchmarks/taint-tracking-v0.md`

In the order of the design: summary, how to read the numbers, results, limits, how to measure again.

- One result section for each row of the design table "Where each number of the report comes from".
- Each number is copied from a raw file, with its `benchstat` interval and the path of the file. A difference that `benchstat` does not mark as significant is "no measurable difference".
- The size of the goroutine structure comes from the log of `TestGoroutineStructureKeepsItsAllocationClass`, run with each tool.
- The section "how to measure again" gives the run ID of the workflow, the measured commit, each command with its environment, and how to run the commands on a local machine.

### Step 11. Leave draft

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

Step 12. Push 2 changes `_docs/benchmarks/**`, so the report workflow runs a second time. The Reviewer compares 1 job of this second run with the committed files of the same job.

Step 13. One review by the Reviewer, then one fix round. The 2 subjects of the review: the method of the measurements, and the report against its raw files.

## Acceptance criteria and their checks

The numbers are the numbers of the criteria table of the design.

| # | Criterion | Check | Where |
|---|---|---|---|
| 1 | One result for each row of the source table, for each tool | The Reviewer reads the report against the table | Step 10, review |
| 2 | Each number is in the raw file that the report names | The Reviewer checks 10 numbers that it selects | Review |
| 3 | Binary size, build time and peak memory of the 3 builds, for each tool | The report section, and the files of the `build` suite | Steps 4, 9, 10 |
| 4 | A second run gives numbers in the same range | 1 job of the second workflow run, compared with the committed files: in the interval, or within 20 % | Step 12 |
| 5 | An "on" run proves that taint tracking works | `TestWovenVariant` and `TestTaintedWorkloads` in the validation; unit test of the environment of each mode | Steps 1, 2, 3 |
| 6 | Control and woven give the same benchmark names in each mode | The job `Benchmarks` of `ci.yml`: 3 modes x 2 tools | Step 5 |
| 7 | The new flags reject an unknown value; the defaults give today's behaviour | Unit tests of the runner | Steps 1, 4 |
| 8 | The build suite writes bytes and nanoseconds on linux and on darwin | Unit test of the conversion; the raw files of the `build` suite | Step 4 |
| 9 | No host name, user name or home path in a committed file | The `grep` of the checks before push 2, in the PR description | Step 11 |
| 10 | The existing tests and the required checks pass | CI on the head of push 2 | After push 2 |

## What this plan does not do

- No change of product code. A cost that looks too large is a line in the report, and a follow-up issue.
- No measurement on a developer machine.
- No performance gate.
