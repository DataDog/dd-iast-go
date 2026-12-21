# Benchmark report for taint tracking

## Outcome

One PR adds the report `_docs/benchmarks/taint-tracking-v0.md`. The report gives the cost of taint tracking for Orchestrion and for otelc, measured on CI runners (linux/amd64):

- the run-time cost when taint tracking is off, when it is on with clean data, and when it is on with tainted data;
- the cost of a woven build: binary size, build time and peak memory.

Each number in the report comes from a raw output file that is in the repository, with the command that made it. A reader can run the same command and compare.

The report has no pass/fail threshold. A cost that looks too large becomes a line in the report and a follow-up issue. This PR does not change product code.

**Main risk:** a shared CI runner is noisy. Each comparison runs its control and its woven processes in alternating order on one runner, and the report gives the confidence interval of each number.

## What exists, and what is missing

The stack already has:

- The runner `benchmarks/overhead/runner`. It builds an unwoven control and a woven variant of the benchmark module, runs each one in new processes in alternating order, and compares them with `benchstat`. It always leaves taint tracking off.
- 15 workloads in `benchmarks/overhead/overhead_test.go`.
- Micro benchmarks in `internal/taint/heapranges/heaprangestest/bench_test.go`. They need test controls that only this package can import, so they stay there. They already measure: the 8 runtime string and slice operations in the 4 gate states (off, armed, live with clean inputs, live with tainted inputs); the quick check in its 3 cases on 16 B, 4 KiB and 1 MiB; `Set`; `Copy`; and the clear hook of the sweep for one span with 1 024 dead tainted objects.
- The CI job `Benchmarks` for each tool: a short smoke run (2 samples of 100 ms).

Missing:

1. A run of the runner with taint tracking on.
2. Six workloads (decision 2), and a method that gives valid numbers with taint tracking on (decision 2a).
3. A measurement of the woven build.
4. Runs that are long enough for a report, and a place for their raw outputs.

## Where each number of the report comes from

| Number in the report | Source | State of this PR |
|---|---|---|
| Off, against an unwoven control | Runner, taint tracking off, all workloads | Exists |
| Armed, with no taint | Micro benchmark of the runtime operations, state "armed" | Exists |
| Live, with clean inputs | Runner, taint tracking on, the clean workloads; micro benchmark, state "live clean" | Runner mode is new |
| Tainted concatenation and conversion | Runner, taint tracking on, `RuntimeLowerings` with a tainted input; micro benchmark, state "live tainted" | Tainted input in the runner is new |
| Tainted SQL sink in a loop | New workload `SQLSink` | New |
| HTTP request, sampled and sampled out | New workload `TracedRequest`, and `HTTPRoundTrip` (Orchestrion only) | New |
| Allocation churn and full GC with 25 % tainted objects | New workloads `AllocationChurn` and `FullGC` (group `memory`) | New |
| Clear hook, worst case for one span | Micro benchmark `SweepHookDeadSpan` | Exists |
| The 3 cases of the check on 16 B, 4 KiB and 1 MiB | Micro benchmark `QuickCheck` | Exists |
| Comparison of exposed memory with its snapshot | New workload `SnapshotCheck` | New |
| Cost when off of the hooks that stop inlining | Runner, taint tracking off, `Fmt` and `StringsAndBytes` | Exists |
| Cost of the counts of the runtime operations and of `io.ReadAll` | Runner, `RuntimeLoweringsCounted` and `ReadAll`, off and on | Runs in "on" mode are new |
| Cost of a request when its labels are dropped, and the point where taint memory is lost | New workload `TaintBurst`: requests with no pause | New |
| Rate of labels that one process can sustain | The reclaim rate of the runtime worker (from the code), and the number of labels of one request (measured by `TracedRequest`) | New |
| Size of the goroutine structure with each tool | The log of the existing test of the allocation class of the goroutine structure, run with each tool | Exists |
| Binary size, build time, peak memory | New runner suite `build` | New |

"Armed" is a state that a normal process leaves at start-up: when taint tracking is on, the self-test taints a value, so the gate is live from the end of `init`. Only the micro benchmark can hold a process in this state, with its test control. The report says so.

## Decisions

### 1. The runner gets a taint tracking mode: `-taint=off|on|sampled-out`

- `off` (default): today's behaviour. No change for the existing commands and the CI smoke job.
- `on`: the processes run with `DD_IAST_TAINT_TRACKING_ENABLED=true` and `DD_IAST_REQUEST_SAMPLING=100`.
- `sampled-out`: the same, with `DD_IAST_REQUEST_SAMPLING=0`.

The runner sets the same environment for the control and for the woven variant. Each mode writes its own `control.txt`, `iast.txt`, `comparison.txt` and `metadata.txt`.

Reason: the sampling rate and the taint tracking switch are read one time at start-up, so one process cannot measure 2 values. A mode of the runner keeps the property that makes its numbers usable: control and woven processes alternate on the same machine.

Three rules follow, for all workloads of the benchmark module:

- **A workload never skips because the build has no taint tracking.** In the control, a "tainted" workload runs the same operations on the same bytes, with no label. Today 2 workloads skip in this case; with `-taint=on` the runner would stop, because the 2 result sets differ. This PR changes them.
- **A woven process in mode `on` must prove that taint tracking works.** The validation test of the woven variant fails when the mode is `on` and heap tracking is not enabled, and each tainted workload fails when its input has no label at its start. Without this, a run on a platform with no support gives "off" numbers with an "on" name.
- **A tainted number is valid only when no label was dropped during its measurement.** Decision 2a gives the method.

Rejected: a second benchmark binary with a build tag for each state (4 builds for each tool, and the states are not build-time facts).

### 2. Six new workloads, in `benchmarks/overhead`

| Workload | Group | What one iteration does | Sub-benchmarks |
|---|---|---|---|
| `TracedRequest` | steady | A handler wrapped with `httptrace.WrapHandler` reads a query parameter, a form value and a header, builds a SQL query with a concatenation and `fmt.Sprintf`, and runs it. The handler is called directly (no network). | 1 |
| `SQLSink` | steady | In a traced request, one query on a `database/sql` driver that does nothing. The query has N parts from N different request values. | N = 1, 10 (the limit of ranges in a report), 64 (the limit of ranges for one object); and a clean query |
| `SnapshotCheck` | steady | In a traced request, a buffer that the application can write has a label; the workload reads its ranges with the function that the SQL sink uses, which compares the bytes with the snapshot. | 4 KiB, and 64 KiB (the scan budget) |
| `FullGC` | memory | Setup, one time, not timed: 100 000 live objects of 64 bytes, a share of them labelled. Timed: one `runtime.GC()` with all the objects live. | 0 % and 25 % labelled |
| `AllocationChurn` | memory | Not timed: allocate 1 024 objects of 64 bytes and label a share of them. Timed: drop them and call `runtime.GC()`, so the sweep clears the dead labelled objects. | 0 % and 25 % labelled |
| `TaintBurst` | burst | The request of `TracedRequest`, in a loop with no pause. It reports the share of the requests that give a finding, the dropped labels and the taint memory that is lost. | 1 |

`RuntimeLowerings` also gets a tainted input when taint tracking is on.

Reasons:

- `TracedRequest` wraps its handler explicitly, so both tools run the same code. `HTTPRoundTrip` (a real server) is traced only with Orchestrion: `dd-trace-go` has no otelc rules for `net/http`. The report gives `HTTPRoundTrip` for Orchestrion, and says for otelc that sampling does not apply to it. `TracedRequest` is the "sampled / sampled out" number for both tools.
- `SQLSink` with many parts is the "heavy taint" case of the design: a value built from many sources. One query for each request, because the limit of 2 vulnerabilities for each request would make the later queries of a loop cheaper than the first one.
- The driver that does nothing keeps the database out of the number.
- `FullGC` measures a collection with live labelled objects, and `AllocationChurn` measures the sweep of dead labelled objects. The 2 costs are in different parts of the runtime, so each workload has one of them in its timed part.

### 2a. A tainted workload runs in batches, and waits for the runtime between them

**The fact** (measured on the first workloads of this PR): one runtime worker adds taint memory and takes back the memory of dead labels, 1 024 records each 10 ms. A benchmark loop makes and drops labels much faster. In a loop of requests with no pause, 67 of 2 000 requests kept their taint; the other requests ran with no label. After about 8 000 requests, the 64 MiB of taint memory were all counted as lost, and the process accepted no label until it ended. So a loop with no pause measures the cost of a dropped label, not the cost of taint.

**The method**, for each workload that makes labels, in mode `on`:

- The timed loop stops after each batch. A batch makes fewer labels than the runtime can hold between 2 passes of its worker.
- Between 2 batches, with the timer stopped, the workload sleeps for one pass of the worker (10 ms), and then waits until the runtime has no dead label that it did not take back (`heapranges.ReadMemoryStats`, `PendingBytes`). The control variant sleeps for the same 10 ms, so that the 2 variants start each batch in a similar state.
- At its end, the workload fails when a label was dropped or when lost taint memory grew during its run. It reports the 2 values as metrics, so the raw file shows that they are 0.
- `TaintBurst` is the exception: it has no pause, on purpose. It runs in its own process, because it uses up the taint memory of the process.

**Three groups of workloads in mode `on`**, selected with the runner flag `-group`:

| Group | Workloads | Length of one sample |
|---|---|---|
| `steady` (default) | All the workloads, except the 2 groups below | A fixed number of iterations (`-benchtime=5000x`) |
| `memory` | `FullGC`, `AllocationChurn` | `-benchtime=50x` |
| `burst` | `TaintBurst` | `-benchtime=10000x` |

Reason for a fixed number of iterations: with the waits, the run time of a workload is the number of its labels divided by the rate of the worker. A sample of 500 ms of timed work on an operation of 50 ns makes 10 million labels, which is more than 3 minutes of waits for one result line.

Mode `off` does not change: no wait, and samples of 500 ms. Mode `sampled-out` runs only the request workloads (`TracedRequest`, `HTTPRequestSources`, `HTTPRoundTrip`, `Health`, `RequestProcessing`), with no wait, because no request makes a label in this mode.

**The micro benchmark of the runtime operations** (`live_tainted` state, in the root module) has the same defect: its results are labelled and die in the loop. This PR gives it the same batches; it can force a pass of the worker with its test control, so it does not sleep.

Rejected:

- A new process for each workload: a request workload loses its labels in its first 100 requests, also in a new process.
- Loops with no pause, with the share of dropped labels next to each number: 97 % of the iterations would have no taint, so the number is not the cost of taint.
- A larger limit of taint memory for the benchmark: the rate of the worker is the limit, not the size.

Limit, stated in the report: a batch starts after a sleep, so its first operations run with a colder CPU cache than in a loop with no pause. Both variants have this effect.

### 3. The woven build is measured by a new suite of the runner: `-suite=build`

For each tool, 3 cold builds of each variant: plain `go test -c` (no tool), control (the tool, without `dd-iast-go`), and woven. Each build has a new empty `GOCACHE`, removed after the build.

| Measure | How |
|---|---|
| Build time | Wall clock of the build command; also user + system CPU time. |
| Peak memory | `ProcessState.SysUsage()` of the build command: the largest resident set size of one process of the build tree. This is the number that `/usr/bin/time` gives. |
| Binary size | Size of the test binary, in bytes. |

The output uses the Go benchmark text format, so `benchstat` compares the variants as it does for the run-time numbers.

Reasons:

- The Go standard library gives the measure with no external tool, and the same code works on the machine of a contributor (linux or darwin; only the unit differs, and the runner writes bytes).
- A cold cache is the worst case and the only state that is the same on each run.
- The built program is the benchmark module itself. It imports `net/http`, `database/sql`, `encoding/json` and the tracer, so it is close to a small web service, and the runner already knows how to build its 2 variants.

Limit, stated in the report: a helper process that a tool starts and does not wait for is not in the peak memory. The peak is for one process, not the sum of the processes that run at the same time.

### 4. The micro benchmarks run with documented commands, not through the runner

With Orchestrion:

```console
DD_IAST_TAINT_TRACKING_ENABLED=true go tool orchestrion go test -run='^$' \
  -bench='^Benchmark(RuntimeLowerings|QuickCheck)$' -benchmem -count=10 -benchtime=200ms -timeout=40m \
  ./internal/taint/heapranges/heaprangestest
DD_IAST_TAINT_TRACKING_ENABLED=true go tool orchestrion go test -run='^$' \
  -bench='^Benchmark(Set|Copy|SweepHookDeadSpan)$' -benchmem -count=10 -benchtime=20000x \
  ./internal/taint/heapranges/heaprangestest
```

With otelc:

```console
DD_IAST_TAINT_TRACKING_ENABLED=true scripts/otelc-test.sh -run='^$' \
  -bench='^Benchmark(RuntimeLowerings|QuickCheck)$' -benchmem -count=10 -benchtime=200ms -timeout=40m
DD_IAST_TAINT_TRACKING_ENABLED=true scripts/otelc-test.sh -run='^$' \
  -bench='^Benchmark(Set|Copy|SweepHookDeadSpan)$' -benchmem -count=10 -benchtime=20000x
```

`Set`, `Copy` and `SweepHookDeadSpan` stop the timer and force a pass of the runtime worker in each iteration, so a sample of 1 second of timed work is millions of passes. They run a fixed number of iterations. The first command has samples of 200 ms: the operations on a tainted input collect the dead objects between their batches, and a sample of 1 second of timed work is about 10 seconds of run time.

Reason: these are the 2 supported ways to run woven tests of the root module. The runner copies and builds only the benchmark module; support for a second module is more code than 4 commands in the report.

### 5. Run length

| Run | Length |
|---|---|
| Runner, mode `off` and mode `sampled-out` | The defaults of the runner: `-count=10 -benchtime=500ms -cpu=1` |
| Runner, mode `on` | `-count=10 -cpu=1`, and the fixed number of iterations of each group (decision 2a) |
| Micro benchmarks | `-count=10`; samples of 200 ms for `RuntimeLowerings` and `QuickCheck`; a fixed number of iterations (`-benchtime=20000x`) for `Set`, `Copy` and `SweepHookDeadSpan` |
| Build suite | 3 builds for each variant |

Reason: 10 samples in new processes give `benchstat` a confidence interval. Longer runs do not remove the noise of a shared CI runner.

### 6. Go version: `stable`

Reason: it is the version that a new user builds with, and the only one that has the hooks of the second `encoding/json` implementation. A second version doubles the run time and the files. The CI smoke job stays on `oldstable`, so both versions run the workloads.

### 7. The raw outputs are files in the repository

```text
_docs/benchmarks/taint-tracking-v0.md
_docs/benchmarks/taint-tracking-v0/
  linux-amd64-ci/<tool>/overhead-off/      control.txt iast.txt comparison.txt metadata.txt
  linux-amd64-ci/<tool>/overhead-on/       (same 4 files)
  linux-amd64-ci/<tool>/overhead-sampled-out/
  linux-amd64-ci/<tool>/micro/             results.txt metadata.txt
  linux-amd64-ci/<tool>/build/             plain.txt control.txt iast.txt comparison.txt metadata.txt
```

`.gitattributes` marks the directory as generated, so GitHub collapses it in the diff.

Reason: a CI artifact expires, and a link to it is dead for the next reader. The files are small text (about 1 MB in total).

### 8. The CI numbers come from a new workflow, `.github/workflows/benchmark-report.yml`

- Trigger: `pull_request`, only when the PR changes `benchmarks/**`, `_docs/benchmarks/**`, the micro benchmark file or the workflow file.
- Jobs: 2 tools x 7 suites (mode `off`; mode `on` with each of its 3 groups; mode `sampled-out`; micro; build) on `ubuntu-latest`, at the report length, each with a 45-minute limit. Each job uploads its output directory as an artifact.
- The Builder downloads the artifacts of one run (`gh run download`) and commits them. The report names the commit that was measured (`metadata.txt` has it). The commit that adds the files changes no code, so the numbers stay true for the head of the PR.
- The workflow is not a required check, and it is not part of `Green CI`.

The existing `Benchmarks` job of `ci.yml` gets the 3 modes and the 3 groups at smoke length (2 samples, short runs), so a later PR that breaks a workload in "on" mode is found.

Reasons: a manual trigger (`workflow_dispatch`) works only for a workflow file that is on the default branch, and this PR is in a stack. A report-length run on each PR of the repository costs about 14 jobs of 15 to 30 minutes with no use.

### 9. Only CI runs are in the report

The report has no numbers from a developer machine. `metadata.txt` gets `cpu_model` and `os_version`, so the report can name the runner hardware.

Reason: a CI run is the only measurement that another person can repeat on the same kind of machine: a push to the PR, or a new run of the workflow, measures again. A developer machine is different for each reader, and other processes run on it during the measurement. The commands work on a developer machine too, and the report says how to run them, for a contributor who wants numbers for a local change.

## The report

Order of `_docs/benchmarks/taint-tracking-v0.md`:

1. **Summary:** one table of 6 to 8 headline numbers for each tool (off; on with clean data; one tainted request; the rate of tainted requests that one process can sustain; build time, peak memory and binary size), with one sentence for each.
2. **How to read the numbers:** what control and woven mean; what the 4 gate states are; do not compare 2 runs or 2 tools in absolute numbers.
3. **Results**, one section for each row of the table "Where each number comes from". The section about the rate of labels says what a process does above this rate: labels are dropped (missed detections, no wrong finding), and taint memory that is lost stays lost until the process starts again. Each number has its `benchstat` interval and the path of its raw file. A difference that `benchstat` marks as not significant is written as "no measurable difference".
4. **Limits:** shared CI runner; the batches of decision 2a; `HTTPRoundTrip` with otelc; the peak memory limit of decision 3.
5. **How to measure again:** each command, the environment and the Go version; how to start the workflow again; how to run the same commands on a local machine.

Rule: the text never gives a number that is not in a raw file of this PR.

## Constraints

- **Isolation:** changes are in `benchmarks/overhead`, `_docs/benchmarks`, `.github/workflows` and `.gitattributes`. No change of product code. `code-coverage.datadog.yml` ignores `benchmarks/`, so the coverage gates do not move.
- **Compatibility:** the default command of the runner, its output files and the CI job names do not change.
- **Rollout:** none. Taint tracking stays off by default.
- **Recovery:** revert the PR.
- **Both tools:** each workload and each suite runs with Orchestrion and with otelc. A difference between the tools is a result in the report, with its reason.
- **Disk:** a cold build cache is 1 to 2 GB. The build suite removes each cache after its build, and stops before a build when the free space is below 5 GB (a CI runner has about 14 GB free).

## Acceptance criteria

| # | Criterion | Kind of check |
|---|---|---|
| 1 | The report has one result for each row of the table "Where each number comes from", for each tool, or the sentence that says why it does not apply. | Review of the report against the table |
| 2 | Each number of the report is in the raw file that the report names. | Review: the Reviewer checks 10 numbers that it selects |
| 3 | The report gives the binary size, the build time and the peak memory of the plain, control and woven builds, for each tool. | Review of the report; raw files of the `build` suite |
| 4 | The report lists each command with its environment. A second run of one job of the workflow gives numbers in the interval of the report, or within 20 %. | Second run of 1 workflow job, compared by the Reviewer |
| 5 | With `-taint=on`, the woven validation fails when heap tracking is not enabled, and a tainted workload fails when its input has no label. | Unit test of the runner (environment of each mode); test of the benchmark module |
| 6 | With each mode, each group and each tool, the control and the woven variant give the same set of benchmark names. | CI smoke job `Benchmarks`, for each tool |
| 7 | The flags `-taint`, `-group` and `-suite` reject an unknown value, and the defaults give today's behaviour. | Unit test of the runner |
| 8 | The build suite writes the 3 measures in bytes and nanoseconds on linux and on darwin. | Unit test of the unit conversion; the raw files of the `build` suite |
| 9 | No committed file has a host name, a user name or a home directory path. | Command in the PR description: a `grep` for these 3 strings on `_docs/benchmarks` prints nothing |
| 10 | The existing tests and the required checks pass with both tools and both Go versions. | CI |
| 11 | No tainted number of the report comes from a run that dropped a label (`TaintBurst` excepted). | The workload fails when a label is dropped or taint memory is lost; the 2 metrics are 0 in the raw files |

## Out of scope

- A change of product code to make a number better.
- A performance gate in CI.
- The user documentation and the list of known limits (a later PR of the stack links this report).
- A measurement on a developer machine, or on a platform that is not linux/amd64.
