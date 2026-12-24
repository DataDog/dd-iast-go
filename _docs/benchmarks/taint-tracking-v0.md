# Taint tracking: benchmark report

This report gives the cost of taint tracking for the 2 build tools, Orchestrion
and otelc: the run-time cost when taint tracking is off, when it is on with
clean data, and when it is on with tainted data; and the cost of a woven build.

All numbers come from one run of the `Benchmark report` workflow on GitHub
runners (linux/amd64, 4 processors, Go 1.27.5): run `51067175820`. The raw files of
that run are in
[`taint-tracking-v0/linux-amd64-ci/`](taint-tracking-v0/linux-amd64-ci). Each
table names its raw file, as a path below that directory. The report has no
pass or fail threshold.

## Summary

Each cell compares the woven variant with a control that is built with the same
tool and without `dd-iast-go`. The value after `±` is the confidence interval
that `benchstat` gives for 10 samples.

| Question | Orchestrion | otelc |
|---|---|---|
| Taint tracking off: one traced request with a SQL query | +1.7 % (13.31 µs ± 1 % to 13.53 µs ± 1 %) | +8.6 % (21.88 µs ± 3 % to 23.77 µs ± 4 %) |
| Taint tracking on, clean data: one request handler with no tracing | +20.2 % (7.449 µs ± 1 % to 8.956 µs ± 2 %) | +18.4 % (6.530 µs ± 4 % to 7.734 µs ± 8 %) |
| Taint tracking on, request not sampled: one traced request with a SQL query | +12.3 % (28.05 µs ± 2 % to 31.52 µs ± 2 %) | +6.8 % (14.55 µs ± 1 % to 15.54 µs ± 4 %) |
| Taint tracking on, request sampled: one tainted request that reports a SQL injection | +479 % (23.41 µs ± 4 % to 135.51 µs ± 3 %) | +501 % (19.73 µs ± 6 % to 118.55 µs ± 1 %) |
| Rate of tainted requests that one process can sustain | Estimate, not measured: about 5 400 requests each second for each processor | The same |
| A loop of such requests with no pause | 0.17 % of the requests report the SQL injection | The same |
| Cold build of the benchmark binary: time (median of 3 builds) | 81.69 s to 96.87 s (31.73 s with no tool) | 48.69 s to 49.41 s (31.79 s with no tool) |
| Cold build: peak memory of one process (median of 3 builds) | 964.9 MiB to 949.3 MiB (402.5 MiB with no tool) | 405.1 MiB to 412.6 MiB (400.5 MiB with no tool) |
| Binary size | 22.08 MiB to 23.01 MiB (21.91 MiB with no tool) | 21.92 MiB to 22.86 MiB (21.91 MiB with no tool) |

The numbers of this table are from one run. The section
[Repeatability](#repeatability) compares them with a second run.

What these lines say:

- **Off:** a traced request costs 2 % to 15 % more in the 2 runs. The largest
  cost when off is in the `strings` and `bytes` calls that have a hook
  (+24 % to +95 % in the 2 runs), because the hooks stop the inlining of small
  functions.
- **On, clean data:** a request handler costs about 18 % to 20 % more in the 2
  runs. A traced request that is not sampled costs about 7 % to 12 % more (one
  run).
- **On, tainted data:** a request that reads 3 request values and builds a SQL
  query from them costs about 86 µs to 117 µs more in the 2 runs. This is the
  cost of the labels, of their propagation and of the report of the finding.
- **Rate:** the runtime takes back the memory of 1 024 label records every
  10 ms for each processor. The rate of requests is an estimate from this
  number; no run measured where the drops start. A process that frees records
  faster than the runtime takes them back drops labels: detections are missed.
  No wrong finding is reported.
- **Build:** the median of the woven build is 15.2 s above the median of the
  control with Orchestrion, and 0.7 s with otelc (one run). Each median is of
  3 builds, with no usable interval. The binary is about 0.94 MiB larger.

## How to read the numbers

- **Control and woven.** Each run builds 2 binaries with the same tool. The
  control has the `dd-trace-go` integrations and not `dd-iast-go`. The woven
  variant has both. The runner starts the 2 binaries in new processes, in
  alternating order, 10 times each.
- **Compare only the 2 variants of one result line.** Do not compare 2 lines, 2
  suites or 2 tools: each job ran on its own runner, and the runners have
  different processors (the `cpu_model` line of each `metadata.txt`). The
  section [Repeatability](#repeatability) gives the size of the difference
  between 2 runs.
- **Intervals.** A difference that `benchstat` does not mark as significant is
  written "no measurable difference".
- **The 4 states of the gate.** Off: taint tracking is off. Armed: it is on,
  and no value was tainted yet. Live with clean data: a value was tainted in the
  process, and the operation has clean inputs. Live with tainted data: the
  operation has tainted inputs. A normal process is armed only during its
  start-up, so only the micro benchmarks measure this state.
- **Batches.** With taint tracking on, a workload that makes labels runs its
  timed loop in batches. Between 2 batches, with the timer stopped, it forces a
  garbage collection, sleeps 10 ms, and waits until the runtime has no label
  record to take back. The control does the collection and the sleep. It does
  not do the last wait, because it has no label record: a pause of the woven
  variant can be longer. All of this is outside the timer. Without the pauses,
  the labels are dropped and the loop measures a dropped label (see
  [Rate of labels](#rate-of-labels-that-one-process-can-sustain)).
- **Effect of the batches on the control.** A batch starts after a sleep, with
  a colder processor cache. So a tainted line of the control can be slower than
  its clean line, with no taint in the control.
- **Sample length.** With taint tracking on, a sample is 2 000 iterations
  (50 for the 2 memory workloads). For an operation of 50 ns this is short, and
  some intervals are wide (up to ± 90 %). The tables give the intervals.
- **No dropped label.** Each tainted result line has the metrics
  `taint-drops/op` and `taint-lost-bytes/op`. They are 0 in all the lines of the
  groups `steady` and `memory` (280 samples for each tool in `steady`). A
  workload fails when one of them is not 0, when taint tracking stops during
  its sample, or when one of its labels is not complete.

## Results

### Taint tracking off

Raw files: `<tool>/overhead-off/comparison.txt`.

| Workload | Orchestrion | otelc |
|---|---|---|
| `TracedRequest` | +1.67 % (13.31 µs to 13.53 µs) | +8.63 % (21.88 µs to 23.77 µs) |
| `RequestProcessing` | +2.26 % (4.453 µs to 4.553 µs) | No measurable difference (6.819 µs, 6.886 µs) |
| `Health` | +0.81 % (2.211 µs to 2.228 µs) | No measurable difference (3.298 µs, 3.304 µs) |
| `HTTPRoundTrip` | +2.52 % (56.94 µs to 58.38 µs) | No measurable difference (41.37 µs, 41.58 µs) |
| `RuntimeLowerings` (8 operations) | 4 with no measurable difference; the others -3.6 % to +1.8 % | 5 with no measurable difference; the others -2.4 % to +12.2 % |
| All workloads (geometric mean) | +8.28 % | +14.71 % |

The geometric mean includes the weak hash and weak cipher workloads (+9 % to
+272 % in this run, +37 % to +277 % in the second run). Their cost is the
report of a finding, and not taint tracking.

**Hooks that stop inlining.** The hooks of `fmt`, `strings` and `bytes` make
some small functions too large for the compiler to inline. This cost is there
when taint tracking is off.

| Workload | Orchestrion | otelc |
|---|---|---|
| `Fmt/string-and-number` | +5.63 % (116.2 ns to 122.8 ns) | +11.82 % (161.1 ns to 180.2 ns) |
| `Fmt/padding` | +6.55 % (126.7 ns to 135.0 ns) | +11.11 % (182.7 ns to 203.0 ns) |
| `Fmt/quoted` | +2.50 % (253.6 ns to 260.0 ns) | +2.61 % (346.4 ns to 355.4 ns) |
| `Fmt/hexadecimal` | +4.25 % (128.2 ns to 133.7 ns) | +5.44 % (176.4 ns to 186.0 ns) |
| `StringsAndBytes/builder` | +29.86 % (62.58 ns to 81.26 ns) | +54.28 % (85.92 ns to 132.55 ns) |
| `StringsAndBytes/join` | +52.17 % (66.50 ns to 101.20 ns) | +79.18 % (94.93 ns to 170.10 ns) |
| `StringsAndBytes/buffer` | +23.94 % (18.57 ns to 23.02 ns) | +25.00 % (28.93 ns to 36.16 ns) |
| `StringsAndBytes/replace` | +92.95 % (84.71 ns to 163.45 ns) | +73.69 % (130.6 ns to 226.8 ns) |
| `StringsAndBytes/upper` | +41.42 % (99.64 ns to 140.90 ns) | +24.23 % (160.2 ns to 199.0 ns) |

**Garbage collection with taint tracking off.** The 2 memory workloads cost
0 % to 7 % more in the woven variant. Raw files:
`<tool>/overhead-off-memory/comparison.txt`.

| Workload | Orchestrion | otelc |
|---|---|---|
| `FullGC/tainted-0` | No measurable difference (1.452 ms, 1.467 ms) | No measurable difference (1.558 ms, 1.563 ms) |
| `FullGC/tainted-25` | No measurable difference (1.445 ms, 1.463 ms) | No measurable difference (1.555 ms, 1.567 ms) |
| `AllocationChurn/tainted-0` | +6.91 % (455.4 µs to 486.9 µs) | No measurable difference (386.5 µs, 398.1 µs) |
| `AllocationChurn/tainted-25` | +4.93 % (456.8 µs to 479.4 µs) | No measurable difference (389.7 µs, 391.7 µs) |
| Live heap at the start (`live-heap-bytes`) | 1.109 MiB and 1.117 MiB | 1.110 MiB and 1.119 MiB |

With taint tracking off, no object has a label, so the 2 sub-benchmarks of each
workload do the same work. These 2 workloads run alone in their process, in
their own suite: the time of a collection follows the live heap of the
process, and the other workloads leave more live memory in the woven process
than in the control (a measurement on a developer machine, in the
[README of the benchmark module](../../benchmarks/overhead/README.md)).

### Armed, with no taint

Raw files: `<tool>/micro/summary.txt` (made with `benchstat results.txt`).
These are numbers of the woven variant only: the micro benchmarks have no
control.

| Operation | Orchestrion: off, armed | otelc: off, armed |
|---|---|---|
| `concat` | 54.42 ns ± 2 %, 54.68 ns ± 2 % | 60.33 ns ± 12 %, 59.64 ns ± 1 % |
| `bytestostring` | 30.41 ns ± 1 %, 30.60 ns ± 14 % | 34.02 ns ± 2 %, 33.31 ns ± 2 % |
| `grow` | 50.02 ns ± 10 %, 49.72 ns ± 1 % | 55.16 ns ± 2 %, 54.37 ns ± 2 % |

The armed state costs the same as the off state, in the intervals.

### Live, with clean data

Raw files: `<tool>/overhead-on-steady/comparison.txt`, and
`<tool>/micro/summary.txt` for the last 2 lines.

| Workload | Orchestrion | otelc |
|---|---|---|
| `Health` | +11.62 % (3.981 µs to 4.444 µs) | +10.31 % (3.540 µs to 3.905 µs) |
| `RequestProcessing` | +20.22 % (7.449 µs to 8.956 µs) | +18.45 % (6.530 µs to 7.734 µs) |
| `HTTPRequestSources/clean` | +22.27 % (7.115 µs to 8.700 µs) | +22.27 % (6.294 µs to 7.696 µs) |
| `ReadAll/clean` | +20.35 % (4.396 µs to 5.291 µs) | +13.08 % (3.918 µs to 4.431 µs) |
| `RuntimeLowerings/concat` | +49.68 % (61.57 ns ± 39 % to 92.15 ns ± 15 %) | +40.41 % (62.38 ns ± 43 % to 87.58 ns ± 15 %) |
| `RuntimeLowerings/runestostring` | No measurable difference (302.7 ns ± 9 % and 300.1 ns ± 6 %) | No measurable difference (259.7 ns ± 12 % and 257.5 ns ± 11 %) |
| Micro, `concat`: off, then live clean | 54.42 ns ± 2 %, 72.17 ns ± 1 % | 60.33 ns ± 12 %, 79.05 ns ± 1 % |
| Micro, `bytestostring`: off, then live clean | 30.41 ns ± 1 %, 39.29 ns ± 1 % | 34.02 ns ± 2 %, 43.06 ns ± 1 % |

The intervals of the `RuntimeLowerings` lines of the runner are wide (samples of
2 000 iterations). The micro benchmark has longer samples and narrow intervals:
for its 8 runtime operations, the median with the gate live and clean data is
2 ns to 19 ns above the median with the gate off. The gate does not go back
to off after the first taint, so this is the cost of the clean path for the
rest of the life of the process.

### Request sampled and not sampled

Raw files: `<tool>/overhead-sampled-out/comparison.txt` (not sampled) and
`<tool>/overhead-on-steady/comparison.txt` (sampled).

| Workload | State | Orchestrion | otelc |
|---|---|---|---|
| `TracedRequest` | Not sampled | +12.35 % (28.05 µs to 31.52 µs) | +6.79 % (14.55 µs to 15.54 µs) |
| `TracedRequest` | Sampled | +478.82 % (23.41 µs ± 4 % to 135.51 µs ± 3 %) | +500.79 % (19.73 µs ± 6 % to 118.55 µs ± 1 %) |
| `HTTPRequestSources/tainted` | Not sampled | +13.76 % (29.41 µs to 33.46 µs) | +7.19 % (15.50 µs to 16.61 µs) |
| `HTTPRequestSources/tainted` | Sampled | +229.88 % (25.35 µs to 83.63 µs) | +262.73 % (20.37 µs to 73.89 µs) |
| `HTTPRoundTrip` | Not sampled | +10.62 % (160.6 µs to 177.7 µs) | +7.00 % (29.79 µs to 31.88 µs) |
| `HTTPRoundTrip` | Sampled | +120.77 % (88.04 µs to 194.36 µs) | +11.04 % (36.14 µs to 40.13 µs) |

`TracedRequest` wraps its handler explicitly, so both tools trace it: it is the
workload to compare the 2 tools on. `HTTPRoundTrip` uses a real `net/http`
server. `dd-trace-go` has no otelc rules for `net/http`, so with otelc nothing
traces this workload and sampling does not apply to it: its 2 lines for otelc
are the cost of clean data.

### Tainted concatenation and conversion

Raw files: `<tool>/overhead-on-steady/comparison.txt`, and
`<tool>/micro/summary.txt` for the micro lines.

| Workload | Orchestrion | otelc |
|---|---|---|
| `RuntimeLowerings/tainted/concat` | 67.18 ns ± 19 % to 738.25 ns ± 2 % | 61.87 ns ± 25 % to 620.75 ns ± 3 % |
| `RuntimeLowerings/tainted/bytestostring` | 37.09 ns ± 14 % to 344.60 ns ± 5 % | 35.77 ns ± 34 % to 297.35 ns ± 5 % |
| `RuntimeLowerings/tainted/stringtorunes` | 153.4 ns ± 10 % to 1 055.0 ns ± 8 % | 134.2 ns ± 11 % to 922.8 ns ± 2 % |
| `SmallStringBytes/tainted` | 11.66 ns ± 7 % to 408.80 ns ± 4 % | 9.921 ns ± 21 % to 360.950 ns ± 4 % |
| Micro, `concat`: off, then live tainted | 54.42 ns ± 2 %, 611.8 ns ± 1 % | 60.33 ns ± 12 %, 649.1 ns ± 3 % |
| Micro, `bytestostring`: off, then live tainted | 30.41 ns ± 1 %, 308.6 ns ± 1 % | 34.02 ns ± 2 %, 305.4 ns ± 2 % |
| `Fmt/string-and-number` | 335.6 ns ± 16 % to 2 075.5 ns ± 3 % | 284.9 ns ± 10 % to 1 790.0 ns ± 3 % |
| `Fmt/quoted` | 561.5 ns ± 7 % to 16 013.5 ns ± 2 % | 466.8 ns ± 7 % to 14 132.5 ns ± 2 % |
| `StringsAndBytes/builder` | 156.4 ns ± 16 % to 2 296.5 ns ± 3 % | 139.9 ns ± 11 % to 1 981.0 ns ± 4 % |
| `StringsAndBytes/replace` | 338.2 ns ± 12 % to 7 652.0 ns ± 2 % | 269.4 ns ± 12 % to 6 712.5 ns ± 3 % |

For the 8 runtime operations of the micro benchmark, the median with a tainted
input is 270 ns to 850 ns above the median with the gate off. The formats and
the `strings` calls that change the bytes of the value (`%q`, `%x`,
`ReplaceAll`, `ToUpper`) cost more: 6 µs to 16 µs for one call.

### Tainted SQL sink

Raw files: `<tool>/overhead-on-steady/comparison.txt`. Each iteration is one
traced request with one query. The query has the given number of request values.

| Workload | Orchestrion | otelc |
|---|---|---|
| `SQLSink/clean` | +180.44 % (23.46 µs ± 5 % to 65.78 µs ± 2 %) | +210.83 % (18.89 µs ± 4 % to 58.72 µs ± 1 %) |
| `SQLSink/parts-1` | +421.74 % (22.97 µs ± 4 % to 119.84 µs ± 2 %) | +400.22 % (20.87 µs ± 7 % to 104.40 µs ± 2 %) |
| `SQLSink/parts-10` | +587.27 % (32.62 µs ± 4 % to 224.15 µs ± 3 %) | +527.29 % (30.44 µs ± 5 % to 190.94 µs ± 1 %) |
| `SQLSink/parts-64` | +910.04 % (79.88 µs ± 2 % to 806.84 µs ± 2 %) | +861.39 % (73.23 µs ± 6 % to 703.98 µs ± 0 %) |

`SQLSink/clean` has 10 tainted request headers and a query with no request
data: its cost is the labels of the request, with no finding. The values come
from separate headers. A request value with more than about 36 tainted parts
(for example a query string with 40 parameters) gets a label with no source,
and the finding then names fewer parts.

### Comparison of exposed memory with its snapshot

Raw files: `<tool>/overhead-on-steady/comparison.txt`. The control is an empty
call (about 3 ns), so the result is the absolute time of the woven variant.

| Buffer | Orchestrion | otelc |
|---|---|---|
| 4 KiB | 2.853 µs ± 2 % | 3.351 µs ± 3 % |
| 64 KiB | 23.133 µs ± 1 % | 39.530 µs ± 4 % |

### Counts of the runtime operations and of `io.ReadAll`

Raw files: `<tool>/overhead-off/comparison.txt` and
`<tool>/overhead-on-steady/comparison.txt`, woven column.
`RuntimeLoweringsCounted` runs the operations of `RuntimeLowerings` with the
count of the hook calls on.

| Line of the woven variant | Orchestrion | otelc |
|---|---|---|
| Off: `concat`, without and with the count | 46.32 ns ± 2 %, 45.80 ns ± 2 % | 63.24 ns ± 3 %, 63.07 ns ± 2 % |
| On: `concat`, without and with the count | 92.15 ns ± 15 %, 104.20 ns ± 8 % | 87.58 ns ± 15 %, 99.87 ns ± 16 % |
| On: `growbuf`, without and with the count | 37.72 ns ± 7 %, 39.08 ns ± 3 % | 34.53 ns ± 10 %, 34.18 ns ± 21 % |

The count shows no cost that is larger than the intervals. For `io.ReadAll`,
no workload runs with the count off, so the cost of the count alone is not
measured. The `ReadAll` rows give the cost of the whole woven path against the
control, in this run:

| Workload | Orchestrion | otelc |
|---|---|---|
| `ReadAll/clean`, off | -7.81 % (1.997 µs to 1.841 µs) | +11.60 % (3.130 µs to 3.493 µs) |
| `ReadAll/clean`, on | +20.35 % (4.396 µs to 5.291 µs) | +13.08 % (3.918 µs to 4.431 µs) |
| `ReadAll/tainted`, on | +388.70 % (1.420 µs ± 13 % to 6.940 µs ± 4 %) | +418.07 % (1.259 µs ± 22 % to 6.523 µs ± 3 %) |

### Counts of dropped labels

The counts are always on. In the groups `steady` and `memory`, no label was
dropped, so these runs include the cost of counters that do not move. The run
with dropped labels is `TaintBurst` below. The cost of the count alone cannot be
separated from these runs.

### Garbage collection

Raw files: `<tool>/overhead-on-memory/comparison.txt`.

| Workload | Orchestrion | otelc |
|---|---|---|
| `FullGC/tainted-0`: a collection with 100 000 live objects | +2.26 % (1.355 ms to 1.385 ms) | +1.95 % (1.868 ms to 1.905 ms) |
| `FullGC/tainted-25`: the same, 1 object in 4 labelled | +9.89 % (1.354 ms to 1.488 ms) | +9.73 % (1.863 ms to 2.045 ms) |
| `AllocationChurn/tainted-0`: the collection of 1 024 dead objects | No measurable difference (547.2 µs, 555.4 µs) | No measurable difference (822.9 µs, 810.7 µs) |
| `AllocationChurn/tainted-25`: the same, 1 object in 4 labelled | No measurable difference (550.9 µs, 555.3 µs) | No measurable difference (828.6 µs, 813.5 µs) |

For `FullGC/tainted-25`, the median of the woven variant is 0.13 ms
(Orchestrion) and 0.18 ms (otelc) above the median of the control. This
difference is for the whole woven variant: the woven `tainted-0` line is also
above its control (0.03 ms and 0.04 ms), so it is not the cost of the labels
alone.

### Clear hook, worst case for one span

Raw files: `<tool>/micro/summary.txt`. `SweepHookDeadSpan` sweeps one span with
1 024 dead labelled objects.

| Tool | Time |
|---|---|
| Orchestrion | 12.97 µs ± 1 % |
| otelc | 14.03 µs ± 2 % |

The goal for this hook was 20 µs at most. The 2 jobs are below it. The time
depends on the processor of the runner (`cpu_model` in `metadata.txt`), so a
different run can give a different value.

### The 3 cases of the check

Raw files: `<tool>/micro/summary.txt`.

| Case | Orchestrion: 16 B, 4 KiB, 1 MiB | otelc: 16 B, 4 KiB, 1 MiB |
|---|---|---|
| A clean object | 9.619 ns, 9.085 ns, 9.647 ns | 10.39 ns, 9.216 ns, 10.35 ns |
| A clean slice of a tainted object | 25.02 ns, 25.05 ns, 25.12 ns | 26.54 ns, 26.39 ns, 26.88 ns |
| A tainted slice, with its ranges | 68.10 ns, 68.72 ns, 70.30 ns | 72.69 ns, 74.02 ns, 74.27 ns |

The check reads the labels of 1 byte of the object. Its cost stays small for
the 3 sizes that are tested: the 3 lines of one case differ by 2.2 ns at most.
Some of these differences are larger than the intervals (for example a clean
object with otelc: 9.216 ns ± 4 % for 4 KiB, and 10.39 ns ± 2 % for 16 B),
so this report does not say that the size has no effect. `Set` is
224.7 ns ± 14 % (Orchestrion) and 247.9 ns ± 18 % (otelc). `Copy` is
370.2 ns ± 8 % and 417.0 ns ± 9 %.

### Rate of labels that one process can sustain

The runtime keeps one record for each labelled object. When a labelled object
dies, or when a write changes its label, the old record goes to a queue of
1 024 entries for each processor. One worker takes back the memory of the
queued records every 10 ms. This gives 102 400 records each second for each
processor.

`TracedRequest` reports 19 for `taint-labels/op` (in
`<tool>/overhead-on-steady/comparison.txt`, the same value in the 10 samples of
each tool). From this, 102 400 / 19 gives about 5 400 tainted requests each
second for each processor. **This is an estimate, not a measured rate**, with
these limits:

- `taint-labels/op` is not a count of queue entries. It is the change of the
  bytes of the label records during one request, divided by 128 (the size of
  the smallest record). A record with many ranges counts for more than 1.
- The bytes include the records that wait for the worker, and that value also
  has the copies of exposed memory (snapshots).
- The worker can take back bytes during the request, which makes the number
  smaller.
- No run sends requests at several fixed rates, so no run shows the rate where
  the drops start.

A request with more tainted data makes more records.

`TaintBurst` is one workload far above the estimate: the request of
`TracedRequest` in a loop with no pause, 10 000 requests for each sample. Its
result is the result of this workload. It is not the result for each rate above
the estimate. Raw files: `<tool>/overhead-on-burst/comparison.txt`.

| Metric of the woven variant | Orchestrion | otelc |
|---|---|---|
| Requests that report the SQL injection (`findings/op`) | 0.0017 ± 0 % | 0.0017 ± 0 % |
| Dropped labels for each request (`taint-drops/op`) | 7.513 ± 6 % | 7.313 ± 3 % |
| Taint memory lost for each request (`taint-lost-bytes/op`) | 5.971 KiB ± 4 % | 6.007 KiB ± 1 % |
| Time of one request | 27.41 µs ± 1 % to 108.31 µs ± 1 % | 28.97 µs ± 2 % to 117.03 µs ± 2 % |

`findings/op` of 0.0017 is 17 requests of 10 000. In this workload:

- **Labels are dropped.** The request then has no taint, and the SQL sink
  reports nothing. This is a missed detection. It is not a wrong finding.
- **Taint memory is lost.** A record that finds the queue full is not used
  again. Lost taint memory stays lost until the process starts again. The
  samples stop at 10 000 requests, so this run does not measure the point
  where the process accepts no label. As arithmetic only: if the loss stays at
  about 6.0 KiB for each request, and if all of the default limit of 64 MiB can
  be lost, the limit is reached after about 11 000 such requests.
- **The time of the request** (108.31 µs with Orchestrion, 117.03 µs with otelc)
  is not comparable with the time of `TracedRequest` in the group `steady`
  (135.51 µs and 118.55 µs). The 2 suites are on different runners, the group
  `steady` has pauses between its batches, and `TaintBurst` also reads the
  findings of each request. So this report does not say how much of the work
  of a request is not done when its labels are dropped.

### Size of the goroutine structure

Raw file: [`taint-tracking-v0/goroutine-structure.txt`](taint-tracking-v0/goroutine-structure.txt).
This number is not from the CI run: it is the log of the test
`TestGoroutineStructureKeepsItsAllocationClass`, run with each tool on
darwin/arm64 with Go 1.27.5.

| Tool | Structure | Allocation class | Class without the 8 bytes of this module |
|---|---|---|---|
| Orchestrion | 480 bytes | 480 bytes | 480 bytes |
| otelc | 520 bytes | 576 bytes | 512 bytes |

With otelc, each goroutine uses 64 bytes more memory, also when taint tracking
is off. With Orchestrion, the size does not change.

### Build

Raw files: `<tool>/build/comparison.txt`. Each variant is built 3 times, each
time with an empty Go build cache. With 3 samples, `benchstat` gives no interval
and marks no difference as significant; the values are the medians.

| Measure | Orchestrion: no tool, control, woven | otelc: no tool, control, woven |
|---|---|---|
| Wall time | 31.73 s, 81.69 s, 96.87 s | 31.79 s, 48.69 s, 49.41 s |
| CPU time | 120.1 s, 301.0 s, 350.1 s | 121.2 s, 176.1 s, 178.6 s |
| Peak memory of one process | 402.5 MiB, 964.9 MiB, 949.3 MiB | 400.5 MiB, 405.1 MiB, 412.6 MiB |
| Binary size | 21.91 MiB, 22.08 MiB, 23.01 MiB | 21.91 MiB, 21.92 MiB, 22.86 MiB |

The control and the woven measures include the build of the tool itself,
because the cache is empty. The built program is the benchmark module: it
imports `net/http`, `database/sql`, `encoding/json` and the tracer.

## Raw files

Each suite has one directory for each tool:
`taint-tracking-v0/linux-amd64-ci/<tool>/<suite>/`.

| Suite | Files |
|---|---|
| `overhead-off`, `overhead-off-memory`, `overhead-on-steady`, `overhead-on-memory`, `overhead-on-burst`, `overhead-sampled-out` | `control.txt` and `iast.txt` (the `go test` output of the 10 samples of each variant), `comparison.txt` (`benchstat` of the 2 files), `metadata.txt` |
| `build` | `plain.txt`, `control.txt` and `iast.txt` (one line for each build), `comparison.txt`, `metadata.txt` |
| `micro` | `results.txt` (the output of the 2 commands), `summary.txt` (`benchstat` of `results.txt`), `metadata.txt` |

`metadata.txt` has the tool, the mode, the group, the measured commit, the Go
version, the processor and the operating system of the runner, and the length
of the run.

The directory `taint-tracking-v0/linux-amd64-ci-second-run/` has the same 4
files for the suites `overhead-off` and `overhead-on-steady` of a second run
(see [Repeatability](#repeatability)).

## Repeatability

A second run of the workflow (run `51078852772`, on the code of the pull request
after its last commit) measured the same workloads again. Its files for the
suites `overhead-off` and `overhead-on-steady` are in
[`taint-tracking-v0/linux-amd64-ci-second-run/`](taint-tracking-v0/linux-amd64-ci-second-run),
with the same file names as the first run. The tables of the other sections
use the first run only.

**Cost of the headline lines in the 2 runs.** Each cell is the difference
between the woven variant and the control, and the median of the woven variant.

| Line | Orchestrion, first run | Orchestrion, second run | otelc, first run | otelc, second run |
|---|---|---|---|---|
| Off: `TracedRequest` | +1.67 % (13.53 µs) | +3.41 % (28.05 µs) | +8.63 % (23.77 µs) | +14.56 % (18.59 µs) |
| Off: `StringsAndBytes/replace` | +92.95 % (163.45 ns) | +62.43 % (272.1 ns) | +73.69 % (226.8 ns) | +95.33 % (186.35 ns) |
| On, clean: `RequestProcessing` | +20.22 % (8.956 µs) | +20.06 % (5.629 µs) | +18.45 % (7.734 µs) | +20.00 % (9.031 µs) |
| On, tainted: `TracedRequest` | +479 % (135.51 µs) | +390 % (108.23 µs) | +501 % (118.55 µs) | +498 % (140.48 µs) |
| On, tainted: `SQLSink/parts-10` | +587 % (224.15 µs) | +500 % (191.61 µs) | +527 % (190.94 µs) | +587 % (232.00 µs) |
| On, tainted: `SQLSink/parts-64` | +910 % (806.84 µs) | +552 % (655.8 µs) | +861 % (703.98 µs) | +905 % (840.81 µs) |
| On, tainted: `ReadAll/tainted` | +389 % (6.940 µs) | +257 % (5.700 µs) | +418 % (6.523 µs) | +415 % (8.089 µs) |
| On, tainted: `RuntimeLowerings/tainted/concat` | +999 % (738.25 ns) | +736 % (594.40 ns) | +903 % (620.75 ns) | +920 % (746.00 ns) |
| On, tainted: `Fmt/quoted` | +2752 % (16 013.5 ns) | +1894 % (11 208.5 ns) | +2928 % (14 132.5 ns) | +2665 % (16 246.0 ns) |
| On, tainted: `StringsAndBytes/replace` | +2163 % (7 652.0 ns) | +1720 % (6 623.0 ns) | +2392 % (6 712.5 ns) | +1963 % (7 868.5 ns) |
| On: `SnapshotCheck/64KiB`, woven median only | 23.133 µs | 17.666 µs | 39.530 µs | 45.274 µs |

**All the lines.** The cost ratio of a line is the median of the woven variant
divided by the median of the control. The table counts the lines whose cost
ratio differs by more than 20 % between the 2 runs, and the medians (2 for each
line) that differ by more than 20 %.

| Suite and tool | Processor, first run | Processor, second run | Cost ratio differs by more than 20 % | Medians that differ by more than 20 % | Largest difference of a median |
|---|---|---|---|---|---|
| `overhead-off`, Orchestrion | AMD EPYC 9V45 | AMD EPYC 7763 | 2 of 54 | 108 of 108 | +431 % (`WeakCipherActiveSpan`, woven) |
| `overhead-on-steady`, Orchestrion | Intel Xeon Platinum 8573C | AMD EPYC 9V45 | 14 of 54 | 69 of 108 | -52 % (`RuntimeLowerings/grow`, woven) |
| `overhead-off`, otelc | AMD EPYC 9V74 | AMD EPYC 9V45 | 1 of 54 | 83 of 108 | -35 % (`StringsAndBytes/buffer`, control) |
| `overhead-on-steady`, otelc | Intel Xeon Platinum 8573C | Intel Xeon Platinum 8573C | 6 of 54 | 34 of 108 | +62 % (`RuntimeLowerings/grow`, control) |

What is stable, what is not, and how to use this report:

- **Stable: the relative cost with taint tracking off, and the relative cost
  of clean data.** With taint tracking off, the cost ratio stays within 20 %
  for 105 of the 108 lines of the 2 tools. With taint tracking on, the request
  handlers with clean data (`Health`, `RequestProcessing`,
  `HTTPRequestSources/clean`, `ReadAll/clean`) stay within 6 %.
- **Not stable: the times, and the relative cost of tainted data on a
  different processor.** A time is true for the processor of its job: on a
  different processor, most medians differ by more than 20 %, and all the
  medians of one job differ by 49 % or more. With Orchestrion, the 2 runs of
  `overhead-on-steady` are on different processors: the cost ratio of
  `TracedRequest` differs by 15 %, the ratio of `SQLSink/parts-64` by 35 %, and
  the ratio of 9 of the 20 tainted operations by more than 20 % (up to 37 %).
  With otelc, the 2 runs are on the same processor model: the ratio of
  `TracedRequest` is the same, and the ratio of 1 of the 20 tainted operations
  differs by 20 %. The fast clean operations (some tens of nanoseconds, with
  samples of 2 000 iterations) have wide intervals in each run, and their ratio
  differs by up to 39 %.
- **Use the order of magnitude of a cost, not its exact value.** For example:
  a tainted request with a SQL injection costs about 5 to 6 times the control
  (about 86 µs to 117 µs more), and a tainted `%q` format costs about 20 to 30
  times the control. Do not use a difference of some percent between 2 lines,
  2 tools or 2 runs.

Two lines of the first run are not confirmed by the second run. With
Orchestrion and taint tracking off, `WeakHashActiveSpan` and
`WeakCipherActiveSpan` are +118.40 % and +9.23 % in the first run, and +252.62 % and
+220.92 % in the second run, which is the range of the other weak hash and
weak cipher lines. These lines measure the report of a finding, and not taint
tracking. With otelc and taint tracking off, `ReadAll/clean` is +11.60 % in the
first run, and has no measurable difference in the second run.

The second run does not have the files of the other suites
(`overhead-off-memory`, `overhead-on-memory`, `overhead-on-burst`,
`overhead-sampled-out`, `micro`, `build`): each of their numbers is from one
run.

## Limits

- **Shared runners.** The jobs ran on shared GitHub runners with different
  processors. The intervals show the noise in one job. They do not show the
  difference between 2 runners.
- **Batches.** The tainted numbers are measured with pauses between batches
  (see [How to read the numbers](#how-to-read-the-numbers)). A batch starts
  with a colder processor cache than a loop with no pause, in both variants.
- **Short samples with taint tracking on.** 2 000 iterations for each sample
  give wide intervals for the fast operations.
- **`HTTPRoundTrip` with otelc** is not traced.
- **Peak memory of a build** is the largest resident memory of one process of
  the build. It is not the sum of the processes that run at the same time, and
  a process that a tool starts and does not wait for is not in it.
- **One platform.** All the numbers but the goroutine structure are for
  linux/amd64.

## How to measure again

The numbers come from run `51067175820` of the workflow
[`Benchmark report`](../../.github/workflows/benchmark-report.yml). The measured
commit is the `revision` line of each `metadata.txt`:
`6c340a1e32954a2ed16d79f67aeff99a7c641e68`, the merge commit that GitHub made for
the pull request that added this report. The pull request has commits after
the measured commit. They change this report, and a check that makes a sample
fail when taint tracking is off at its start. They change no code of a
measured path. The second run (`51078852772`) measured the last of these commits:
its `metadata.txt` files have its own `revision`.

**On CI.** The workflow starts for a pull request that changes
`benchmarks/**`, `_docs/benchmarks/**`, the micro benchmark file or the
workflow file. Each of its 16 jobs (2 tools and 8 suites) uploads its output
directory as an artifact named `benchmark-report-<tool>-<suite>`. A new run of
one job measures that suite again.

**On a local machine.** From the repository root, with `<tool>` equal to
`orchestrion` or `otelc`. The runner writes its files to a temporary directory;
add `-outputdir=<directory>` to select one.

| Suite | Command |
|---|---|
| `overhead-off` | `go -C benchmarks/overhead run ./runner -tool=<tool> -taint=off` |
| `overhead-off-memory` | `go -C benchmarks/overhead run ./runner -tool=<tool> -taint=off -group=memory` |
| `overhead-on-steady` | `go -C benchmarks/overhead run ./runner -tool=<tool> -taint=on -group=steady` |
| `overhead-on-memory` | `go -C benchmarks/overhead run ./runner -tool=<tool> -taint=on -group=memory` |
| `overhead-on-burst` | `go -C benchmarks/overhead run ./runner -tool=<tool> -taint=on -group=burst` |
| `overhead-sampled-out` | `go -C benchmarks/overhead run ./runner -tool=<tool> -taint=sampled-out` |
| `build` | `go -C benchmarks/overhead run ./runner -tool=<tool> -suite=build` |

The runner sets the environment of the benchmark processes:

| Mode | Environment |
|---|---|
| `off` | `DD_IAST_ENABLED=true`, `DD_IAST_REQUEST_SAMPLING=100`, `DD_IAST_DEDUPLICATION_ENABLED=false`, `DD_IAST_TAINT_TRACKING_ENABLED=false` |
| `on` | The same, with `DD_IAST_TAINT_TRACKING_ENABLED=true` |
| `sampled-out` | The same as `on`, with `DD_IAST_REQUEST_SAMPLING=0` |

Each run has 10 samples for each variant, with `GOMAXPROCS=1`. A sample is
500 ms for each workload in the modes `off` and `sampled-out`, and a fixed
number of iterations in mode `on`: 2 000 (`steady`), 50 (`memory`) and 10 000
(`burst`). Each `metadata.txt` has the values of its run.

The micro benchmarks (suite `micro`) are 2 commands for each tool, with
`DD_IAST_TAINT_TRACKING_ENABLED=true`:

```console
go tool orchestrion go test -run='^$' \
  -bench='^Benchmark(RuntimeLowerings|QuickCheck)$' -benchmem -count=10 -benchtime=200ms -timeout=40m \
  ./internal/taint/heapranges/heaprangestest
go tool orchestrion go test -run='^$' \
  -bench='^Benchmark(Set|Copy|SweepHookDeadSpan)$' -benchmem -count=10 -benchtime=20000x \
  ./internal/taint/heapranges/heaprangestest
```

```console
scripts/otelc-test.sh -run='^$' \
  -bench='^Benchmark(RuntimeLowerings|QuickCheck)$' -benchmem -count=10 -benchtime=200ms -timeout=40m
scripts/otelc-test.sh -run='^$' \
  -bench='^Benchmark(Set|Copy|SweepHookDeadSpan)$' -benchmem -count=10 -benchtime=20000x
```

`summary.txt` of the suite `micro` is the output of `benchstat results.txt`
(`go -C benchmarks/overhead tool benchstat <path>/results.txt`).

The [README of the benchmark module](../../benchmarks/overhead/README.md) gives
the workloads, the flags of the runner and the reason for the batches.
