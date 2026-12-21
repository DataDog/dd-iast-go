# Benchmark report for taint tracking

## Outcome

One PR adds the report `_docs/benchmarks/taint-tracking-v0.md`. The report gives the cost of taint tracking for Orchestrion and for otelc, on a CI runner (linux/amd64) and on one developer machine (darwin/arm64):

- the run-time cost when taint tracking is off, when it is on with clean data, and when it is on with tainted data;
- the cost of a woven build: binary size, build time and peak memory.

Each number in the report comes from a raw output file that is in the repository, with the command that made it. A reader can run the same command and compare.

The report has no pass/fail threshold. A cost that looks too large becomes a line in the report and a follow-up issue. This PR does not change product code.

**Main risk:** the measurement on the developer machine is long (about 2 hours for both tools). Each command is kept below 30 minutes, so that one failed command does not lose the others.

## What exists, and what is missing

The stack already has:

- The runner `benchmarks/overhead/runner`. It builds an unwoven control and a woven variant of the benchmark module, runs each one in new processes in alternating order, and compares them with `benchstat`. It always leaves taint tracking off.
- 15 workloads in `benchmarks/overhead/overhead_test.go`.
- Micro benchmarks in `internal/taint/heapranges/heaprangestest/bench_test.go`. They need test controls that only this package can import, so they stay there. They already measure: the 8 runtime string and slice operations in the 4 gate states (off, armed, live with clean inputs, live with tainted inputs); the quick check in its 3 cases on 16 B, 4 KiB and 1 MiB; `Set`; `Copy`; and the clear hook of the sweep for one span with 1 024 dead tainted objects.
- The CI job `Benchmarks` for each tool: a short smoke run (2 samples of 100 ms).

Missing:

1. A run of the runner with taint tracking on.
2. Five workloads (decision 2).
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
| Allocation churn and full GC with 25 % tainted objects | New workloads `AllocationChurn` and `FullGC` | New |
| Clear hook, worst case for one span | Micro benchmark `SweepHookDeadSpan` | Exists |
| The 3 cases of the check on 16 B, 4 KiB and 1 MiB | Micro benchmark `QuickCheck` | Exists |
| Comparison of exposed memory with its snapshot | New workload `SnapshotCheck` | New |
| Cost when off of the hooks that stop inlining | Runner, taint tracking off, `Fmt` and `StringsAndBytes` | Exists |
| Cost of the counts of the runtime operations and of `io.ReadAll` | Runner, `RuntimeLoweringsCounted` and `ReadAll`, off and on | Runs in "on" mode are new |
| Cost of the counts of dropped labels | Runner, taint tracking on: the metric `taint-drops/op` of the tainted workloads, and the same workloads when no label is dropped | Runs in "on" mode are new |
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

Two rules follow, for all workloads of the benchmark module:

- **A workload never skips because the build has no taint tracking.** In the control, a "tainted" workload runs the same operations on the same bytes, with no label. Today 3 workloads skip in this case; with `-taint=on` the runner would stop, because the 2 result sets differ. This PR changes them.
- **A woven process in mode `on` must prove that taint tracking works.** The validation test of the woven variant fails when the mode is `on` and heap tracking is not enabled, and each tainted workload fails when its input has no label at its start. Without this, a run on a platform with no support gives "off" numbers with an "on" name.

Rejected: a second benchmark binary with a build tag for each state (4 builds for each tool, and the states are not build-time facts).

### 2. Five new workloads, in `benchmarks/overhead`

| Workload | What one iteration does | Sub-benchmarks |
|---|---|---|
| `TracedRequest` | A handler wrapped with `httptrace.WrapHandler` reads a query parameter, a form value and a header, builds a SQL query with a concatenation and `fmt.Sprintf`, and runs it. The handler is called directly (no network). | 1 |
| `SQLSink` | In a traced request, one query on a `database/sql` driver that does nothing. The query has N parts from N different request values. | N = 1, 10 (the limit of ranges in a report), 64 (the limit of ranges for one object); and a clean query |
| `AllocationChurn` | Allocates 4 096 objects of 64 bytes, labels a share of them, drops them. | 0 % and 25 % labelled |
| `FullGC` | Drops the set of the iteration before, allocates and labels 100 000 objects of 64 bytes, then calls `runtime.GC()`. Only the `runtime.GC()` call is timed. | 0 % and 25 % labelled |
| `SnapshotCheck` | In a traced request, a buffer that the application can write has a label; the workload reads its ranges with the function that the SQL sink uses, which compares the bytes with the snapshot. | 4 KiB, and 64 KiB (the scan budget) |

`RuntimeLowerings` also gets a tainted input when taint tracking is on.

Reasons:

- `TracedRequest` wraps its handler explicitly, so both tools run the same code. `HTTPRoundTrip` (a real server) is traced only with Orchestrion: `dd-trace-go` has no otelc rules for `net/http`. The report gives `HTTPRoundTrip` for Orchestrion, and says for otelc that sampling does not apply to it. `TracedRequest` is the "sampled / sampled out" number for both tools.
- `SQLSink` with many parts is the "heavy taint" case of the design: a value built from many sources. One query for each request, because the limit of 2 vulnerabilities for each request would make the later queries of a loop cheaper than the first one.
- The driver that does nothing keeps the database out of the number.
- Each tainted workload reports `taint-drops/op` (the helper exists). A benchmark makes taint faster than the runtime gets taint memory back, so a part of the iterations can run with no label. The report gives this share next to each tainted number.

### 3. The woven build is measured by a new suite of the runner: `-suite=build`

For each tool, 3 cold builds of each variant: plain `go test -c` (no tool), control (the tool, without `dd-iast-go`), and woven. Each build has a new empty `GOCACHE`, removed after the build.

| Measure | How |
|---|---|
| Build time | Wall clock of the build command; also user + system CPU time. |
| Peak memory | `ProcessState.SysUsage()` of the build command: the largest resident set size of one process of the build tree. This is the number that `/usr/bin/time` gives. |
| Binary size | Size of the test binary, in bytes. |

The output uses the Go benchmark text format, so `benchstat` compares the variants as it does for the run-time numbers.

Reasons:

- The Go standard library gives the same measure on linux and on darwin; only the unit differs (KiB on linux, bytes on darwin), and the runner writes bytes. `/usr/bin/time` has different flags and output on the 2 systems.
- A cold cache is the worst case and the only state that is the same on 2 machines.
- The built program is the benchmark module itself. It imports `net/http`, `database/sql`, `encoding/json` and the tracer, so it is close to a small web service, and the runner already knows how to build its 2 variants.

Limit, stated in the report: a helper process that a tool starts and does not wait for is not in the peak memory. The peak is for one process, not the sum of the processes that run at the same time.

### 4. The micro benchmarks run with documented commands, not through the runner

```console
DD_IAST_TAINT_TRACKING_ENABLED=true go tool orchestrion go test -run='^$' \
  -bench='^Benchmark(RuntimeLowerings|QuickCheck|Set|Copy|SweepHookDeadSpan)$' -benchmem -count=10 \
  ./internal/taint/heapranges/heaprangestest
DD_IAST_TAINT_TRACKING_ENABLED=true scripts/otelc-test.sh -run='^$' \
  -bench='^Benchmark(RuntimeLowerings|QuickCheck|Set|Copy|SweepHookDeadSpan)$' -benchmem -count=10
```

Reason: these are the 2 supported ways to run woven tests of the root module. The runner copies and builds only the benchmark module; support for a second module is more code than 2 commands in the report.

### 5. Run length: the defaults of the runner

`-count=10 -benchtime=500ms -cpu=1` for the runner, `-count=10` for the micro benchmarks, 3 builds for each variant. The same values on the 2 machines.

Reason: 10 samples in new processes give `benchstat` a confidence interval. About 60 result lines, 2 variants and 10 samples take about 12 minutes for one mode. Longer runs do not remove the noise of a shared CI runner.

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
  darwin-arm64-laptop/...                  (same tree)
```

`.gitattributes` marks the directory as generated, so GitHub collapses it in the diff.

Reason: a CI artifact expires, and a link to it is dead for the next reader. The files are small text (about 1 MB in total).

### 8. The CI numbers come from a new workflow, `.github/workflows/benchmark-report.yml`

- Trigger: `pull_request`, only when the PR changes `benchmarks/**`, `_docs/benchmarks/**`, the micro benchmark file or the workflow file.
- Jobs: 2 tools x 5 suites (3 runner modes, micro, build) on `ubuntu-latest`, at the report length, each with a 45-minute limit. Each job uploads its output directory as an artifact.
- The Builder downloads the artifacts of one run (`gh run download`) and commits them. The report names the commit that was measured (`metadata.txt` has it). The commit that adds the files changes no code, so the numbers stay true for the head of the PR.
- The workflow is not a required check, and it is not part of `Green CI`.

The existing `Benchmarks` job of `ci.yml` gets the 3 modes at smoke length (`-count=2 -benchtime=100ms`), so a later PR that breaks a workload in "on" mode is found.

Reasons: a manual trigger (`workflow_dispatch`) works only for a workflow file that is on the default branch, and this PR is in a stack. A report-length run on each PR of the repository costs about 10 jobs of 15 to 30 minutes with no use.

### 9. The developer machine is the machine where the squad's agents run

The report names it by hardware model, CPU, memory and OS version. `metadata.txt` gets `cpu_model` and `os_version`. No host name, no user name and no home directory path is in a committed file.

Reason: the criterion asks for a named machine so that a reader can judge the numbers. The repository is public, so the name is the hardware, not the owner.

Limit, stated in the report: other processes run on this machine during the measurement. The alternating samples and `-cpu=1` reduce the effect; the confidence intervals of `benchstat` show what remains.

## The report

Order of `_docs/benchmarks/taint-tracking-v0.md`:

1. **Summary:** one table of 6 to 8 headline numbers for each tool (off; on with clean data; one tainted request; build time, peak memory and binary size), with one sentence for each.
2. **How to read the numbers:** what control and woven mean; what the 4 gate states are; do not compare 2 machines or 2 tools in absolute numbers.
3. **Results**, one section for each row of the table "Where each number comes from". Each number has its `benchstat` interval and the path of its raw file. A difference that `benchstat` marks as not significant is written as "no measurable difference".
4. **Limits:** shared CI runner; developer machine under load; `taint-drops/op`; `HTTPRoundTrip` with otelc; the peak memory limit of decision 3.
5. **How to measure again:** each command, the environment, the Go version, and the 2 machines.

Rule: the text never gives a number that is not in a raw file of this PR.

## Constraints

- **Isolation:** changes are in `benchmarks/overhead`, `_docs/benchmarks`, `.github/workflows` and `.gitattributes`. No change of product code. `code-coverage.datadog.yml` ignores `benchmarks/`, so the coverage gates do not move.
- **Compatibility:** the default command of the runner, its output files and the CI job names do not change.
- **Rollout:** none. Taint tracking stays off by default.
- **Recovery:** revert the PR.
- **Both tools:** each workload and each suite runs with Orchestrion and with otelc. A difference between the tools is a result in the report, with its reason.
- **Disk:** a cold build cache is 1 to 2 GB. The build suite removes each cache after its build, and stops before a build when the free space is below 20 GB.

## Acceptance criteria

| # | Criterion | Kind of check |
|---|---|---|
| 1 | The report has one result for each row of the table "Where each number comes from", for each tool and each machine, or the sentence that says why it does not apply. | Review of the report against the table |
| 2 | Each number of the report is in the raw file that the report names. | Review: the Reviewer checks 10 numbers that it selects |
| 3 | The report gives the binary size, the build time and the peak memory of the plain, control and woven builds, for each tool and each machine. | Review of the report; raw files of the `build` suite |
| 4 | The report lists each command with its environment. The Reviewer runs one runner command again on the developer machine and gets numbers in the interval of the report, or within 20 %. | Manual re-run by the Reviewer |
| 5 | With `-taint=on`, the woven validation fails when heap tracking is not enabled, and a tainted workload fails when its input has no label. | Unit test of the runner (environment of each mode); test of the benchmark module |
| 6 | With each mode and each tool, the control and the woven variant give the same set of benchmark names. | CI smoke job `Benchmarks`, 3 modes x 2 tools |
| 7 | The flags `-taint` and `-suite` reject an unknown value, and the defaults give today's behaviour. | Unit test of the runner |
| 8 | The build suite writes the 3 measures in bytes and nanoseconds on linux and on darwin. | Unit test of the unit conversion; the raw files of the 2 machines |
| 9 | No committed file has a host name, a user name or a home directory path. | Command in the PR description: a `grep` for these 3 strings on `_docs/benchmarks` prints nothing |
| 10 | The existing tests and the required checks pass with both tools and both Go versions. | CI |

## Out of scope

- A change of product code to make a number better.
- A performance gate in CI.
- The user documentation and the list of known limits (a later PR of the stack links this report).
- A measurement on linux/arm64 or darwin/amd64.
