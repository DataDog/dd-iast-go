# Taint tracking: benchmark report

This report gives the cost of taint tracking for the 2 build tools, Orchestrion
and otelc: the run-time cost when taint tracking is off, when it is on with
clean data, and when it is on with tainted data; and the cost of a woven build.

All numbers come from 2 runs of the `Benchmark report` workflow on GitHub
runners (linux/amd64, 4 processors, Go 1.27.5): run `50842114520` for all the
suites but one, and run `51024334683` for the suite `overhead-off-memory`. The
raw files of the 2 runs are in
[`taint-tracking-v0/linux-amd64-ci/`](taint-tracking-v0/linux-amd64-ci). Each
table names its raw file, as a path below that directory. The report has no
pass or fail threshold.

## Summary

Each cell compares the woven variant with a control that is built with the same
tool and without `dd-iast-go`. The value after `±` is the confidence interval
that `benchstat` gives for 10 samples.

| Question | Orchestrion | otelc |
|---|---|---|
| Taint tracking off: one traced request with a SQL query | No measurable difference (20.68 µs ± 5 % and 20.83 µs ± 4 %) | +3.8 % (23.19 µs ± 1 % to 24.07 µs ± 2 %) |
| Taint tracking on, clean data: one request handler with no tracing | +21.5 % (7.356 µs ± 3 % to 8.938 µs ± 2 %) | +18.6 % (7.683 µs ± 1 % to 9.110 µs ± 2 %) |
| Taint tracking on, request not sampled: one traced request with a SQL query | +12.3 % (27.33 µs ± 1 % to 30.69 µs ± 1 %) | +9.7 % (19.39 µs ± 4 % to 21.27 µs ± 4 %) |
| Taint tracking on, request sampled: one tainted request that reports a SQL injection | +483 % (24.02 µs ± 11 % to 140.13 µs ± 9 %) | +452 % (25.71 µs ± 5 % to 141.94 µs ± 2 %) |
| Rate of tainted requests that one process can sustain | Estimate, not measured: about 5 400 requests each second for each processor | The same |
| A loop of such requests with no pause | 0.17 % of the requests report the SQL injection | The same |
| Cold build of the benchmark binary: time (median of 3 builds) | 82.50 s to 97.06 s (31.63 s with no tool) | 48.68 s to 50.53 s (34.36 s with no tool) |
| Cold build: peak memory of one process (median of 3 builds) | 981.2 MiB to 981.5 MiB (404.4 MiB with no tool) | 402.4 MiB to 413.8 MiB (403.7 MiB with no tool) |
| Binary size | 22.05 MiB to 22.99 MiB (21.89 MiB with no tool) | 21.89 MiB to 22.84 MiB (21.89 MiB with no tool) |

What these lines say:

- **Off:** a request costs the same, or a few percent more. The largest cost
  when off is in the `strings` and `bytes` calls that have a hook (+24 % to
  +82 %), because the hooks stop the inlining of small functions.
- **On, clean data:** a request handler costs about 20 % more, also when the
  request is not sampled (about 10 % to 12 % more for a traced request).
- **On, tainted data:** a request that reads 3 request values and builds a SQL
  query from them costs about 116 µs more. This is the cost of the labels, of
  their propagation and of the report of the finding.
- **Rate:** the runtime takes back the memory of 1 024 label records every
  10 ms for each processor. The rate of requests is an estimate from this
  number; no run measured where the drops start. A process that frees records
  faster than the runtime takes them back drops labels: detections are missed.
  No wrong finding is reported.
- **Build:** the median of the woven build is 14.6 s above the median of the
  control with Orchestrion, and 1.9 s with otelc. Each median is of 3 builds,
  with no usable interval. The binary is about 0.95 MiB larger.

## How to read the numbers

- **Control and woven.** Each run builds 2 binaries with the same tool. The
  control has the `dd-trace-go` integrations and not `dd-iast-go`. The woven
  variant has both. The runner starts the 2 binaries in new processes, in
  alternating order, 10 times each.
- **Compare only the 2 variants of one result line.** Do not compare 2 lines, 2
  runs or 2 tools: each job ran on its own runner, and the runners have
  different processors (the `cpu_model` line of each `metadata.txt`).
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
  a colder processor cache. So the tainted lines of the control are slower than
  its clean lines (for example `RuntimeLowerings/tainted/concat` against
  `RuntimeLowerings/concat`), with no taint in the control.
- **Sample length.** With taint tracking on, a sample is 2 000 iterations
  (50 for the 2 memory workloads). For an operation of 50 ns this is short, and
  some intervals are wide (up to ± 107 %). The tables give the intervals.
- **No dropped label.** Each tainted result line has the metrics
  `taint-drops/op` and `taint-lost-bytes/op`. They are 0 in all the lines of the
  groups `steady` and `memory` (280 samples for each tool in `steady`), and the
  workload fails if they are not. A workload writes the 2 metrics only when
  taint tracking is active at the end of its sample. In the files `iast.txt` of
  `overhead-on-steady` and `overhead-on-memory`, each of the 320 result lines of
  the tainted workloads of each tool has the 2 metrics, so taint tracking did
  not stop in a sample.

## Results

### Taint tracking off

Raw files: `<tool>/overhead-off/comparison.txt`.

| Workload | Orchestrion | otelc |
|---|---|---|
| `TracedRequest` | No measurable difference (20.68 µs, 20.83 µs) | +3.78 % (23.19 µs to 24.07 µs) |
| `RequestProcessing` | No measurable difference (6.449 µs, 6.577 µs) | +2.21 % (7.795 µs to 7.967 µs) |
| `Health` | No measurable difference (3.126 µs, 3.260 µs) | +1.71 % (4.003 µs to 4.072 µs) |
| `HTTPRoundTrip` | +7.39 % (101.5 µs to 109.0 µs) | +0.72 % (32.70 µs to 32.93 µs) |
| `RuntimeLowerings` (8 operations) | 4 with no measurable difference; the others +2.9 % to +14.2 % | 2 with no measurable difference; the others -3.7 % to +15.4 % |
| All workloads (geometric mean) | +15.49 % | +17.22 % |

The geometric mean includes the weak hash and weak cipher workloads (+31 % to
+280 %). Their cost is the report of a finding, and not taint tracking. It also
includes the lines of the 2 memory workloads that the end of this section says
not to use.

**Hooks that stop inlining.** The hooks of `fmt`, `strings` and `bytes` make
some small functions too large for the compiler to inline. This cost is there
when taint tracking is off.

| Workload | Orchestrion | otelc |
|---|---|---|
| `Fmt/string-and-number` | +6.41 % (173.2 ns to 184.3 ns) | +10.21 % (203.3 ns to 224.0 ns) |
| `Fmt/padding` | +4.32 % (200.5 ns to 209.1 ns) | +8.69 % (245.0 ns to 266.3 ns) |
| `Fmt/quoted` | No measurable difference | +4.32 % (398.0 ns to 415.2 ns) |
| `Fmt/hexadecimal` | No measurable difference | +4.43 % (212.3 ns to 221.8 ns) |
| `StringsAndBytes/builder` | +29.91 % (91.41 ns to 118.75 ns) | +28.96 % (115.2 ns to 148.5 ns) |
| `StringsAndBytes/join` | +48.57 % (101.5 ns to 150.8 ns) | +54.28 % (125.4 ns to 193.6 ns) |
| `StringsAndBytes/buffer` | +28.26 % (28.10 ns to 36.04 ns) | +24.01 % (29.32 ns to 36.36 ns) |
| `StringsAndBytes/replace` | +62.89 % (137.1 ns to 223.4 ns) | +82.31 % (151.2 ns to 275.7 ns) |
| `StringsAndBytes/upper` | +41.53 % (145.3 ns to 205.7 ns) | +29.82 % (184.2 ns to 239.2 ns) |

**Garbage collection with taint tracking off.** Alone in their process, the 2
memory workloads cost 0 % to 3 % more in the woven variant. Raw files:
`<tool>/overhead-off-memory/comparison.txt`.

| Workload | Orchestrion | otelc |
|---|---|---|
| `FullGC/tainted-0` | No measurable difference (1.889 ms, 1.896 ms) | No measurable difference (1.341 ms, 1.345 ms) |
| `FullGC/tainted-25` | +1.28 % (1.877 ms to 1.901 ms) | +1.02 % (1.333 ms to 1.346 ms) |
| `AllocationChurn/tainted-0` | +2.37 % (691.8 µs to 708.2 µs) | +3.22 % (445.6 µs to 459.9 µs) |
| `AllocationChurn/tainted-25` | +2.33 % (694.7 µs to 710.9 µs) | +2.53 % (446.2 µs to 457.5 µs) |
| Live heap at the start (`live-heap-bytes`) | 1.109 MiB and 1.117 MiB | 1.110 MiB and 1.119 MiB |

With taint tracking off, no object has a label, so the 2 sub-benchmarks of each
workload do the same work.

The files `<tool>/overhead-off/comparison.txt` also have lines for these 2
workloads, with a larger difference: `FullGC` +20.6 % to +24.5 % (Orchestrion)
and +45.6 % to +45.9 % (otelc), and `AllocationChurn` +72.9 % to +73.6 % and
+144.0 % to +146.5 %. Do not use these lines. In that run, the 2 workloads ran
last, in a process that ran all the other workloads before. The time of a
collection follows the live heap of the process, and the woven process had more
live memory than the control at that point. That run has no metric for the live
heap, so its files do not prove this cause. The cause comes from the run of
`overhead-off-memory`, where the 2 variants start with the same live heap and
the difference is 0 % to 3 %, and from a measurement on a developer machine
(in the [README of the benchmark module](../../benchmarks/overhead/README.md)).
The runner now measures the 2 workloads alone, and a new run of `overhead-off`
has no line for `FullGC`, `AllocationChurn` and `TaintBurst`.

### Armed, with no taint

Raw files: `<tool>/micro/summary.txt` (made with `benchstat results.txt`).
These are numbers of the woven variant only: the micro benchmarks have no
control.

| Operation | Orchestrion: off, armed | otelc: off, armed |
|---|---|---|
| `concat` | 61.34 ns ± 4 %, 58.53 ns ± 5 % | 71.88 ns ± 1 %, 72.77 ns ± 2 % |
| `bytestostring` | 33.09 ns ± 2 %, 32.94 ns ± 3 % | 40.84 ns ± 1 %, 40.79 ns ± 1 % |
| `grow` | 56.73 ns ± 1 %, 57.91 ns ± 2 % | 65.71 ns ± 2 %, 65.00 ns ± 1 % |

The armed state costs the same as the off state, in the intervals.

### Live, with clean data

Raw files: `<tool>/overhead-on-steady/comparison.txt`, and
`<tool>/micro/summary.txt` for the last 2 lines.

| Workload | Orchestrion | otelc |
|---|---|---|
| `Health` | +10.10 % (4.034 µs to 4.442 µs) | +10.26 % (4.109 µs to 4.530 µs) |
| `RequestProcessing` | +21.51 % (7.356 µs to 8.938 µs) | +18.57 % (7.683 µs to 9.110 µs) |
| `HTTPRequestSources/clean` | +22.52 % (7.165 µs to 8.779 µs) | +25.21 % (7.208 µs to 9.025 µs) |
| `ReadAll/clean` | +27.71 % (4.173 µs to 5.330 µs) | +26.17 % (4.307 µs to 5.433 µs) |
| `RuntimeLowerings/concat` | +34.87 % (75.37 ns ± 27 % to 101.65 ns ± 16 %) | +58.36 % (70.19 ns ± 22 % to 111.15 ns ± 14 %) |
| `RuntimeLowerings/runestostring` | No measurable difference | No measurable difference |
| Micro, `concat`: off, then live clean | 61.34 ns ± 4 %, 75.75 ns ± 2 % | 71.88 ns ± 1 %, 96.42 ns ± 1 % |
| Micro, `bytestostring`: off, then live clean | 33.09 ns ± 2 %, 42.20 ns ± 2 % | 40.84 ns ± 1 %, 54.62 ns ± 1 % |

The intervals of the `RuntimeLowerings` lines of the runner are wide (samples of
2 000 iterations). The micro benchmark has longer samples and narrow intervals:
a runtime operation on clean data costs about 9 ns to 25 ns more when the gate
is live. The gate does not go back to off after the first taint, so this is the
cost of the clean path for the rest of the life of the process.

### Request sampled and not sampled

Raw files: `<tool>/overhead-sampled-out/comparison.txt` (not sampled) and
`<tool>/overhead-on-steady/comparison.txt` (sampled).

| Workload | State | Orchestrion | otelc |
|---|---|---|---|
| `TracedRequest` | Not sampled | +12.30 % (27.33 µs to 30.69 µs) | +9.65 % (19.39 µs to 21.27 µs) |
| `TracedRequest` | Sampled | +483.30 % (24.02 µs ± 11 % to 140.13 µs ± 9 %) | +452.16 % (25.71 µs ± 5 % to 141.94 µs ± 2 %) |
| `HTTPRequestSources/tainted` | Not sampled | +12.68 % (28.87 µs to 32.53 µs) | +9.07 % (20.48 µs to 22.34 µs) |
| `HTTPRequestSources/tainted` | Sampled | +238.29 % (25.71 µs to 86.97 µs) | +234.16 % (26.26 µs to 87.73 µs) |
| `HTTPRoundTrip` | Not sampled | +10.72 % (155.4 µs to 172.1 µs) | +11.95 % (39.98 µs to 44.76 µs) |
| `HTTPRoundTrip` | Sampled | +118.22 % (91.15 µs to 198.91 µs) | +9.75 % (42.47 µs to 46.61 µs) |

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
| `RuntimeLowerings/tainted/concat` | 76.28 ns ± 34 % to 758.80 ns ± 5 % | 74.00 ns ± 28 % to 750.00 ns ± 8 % |
| `RuntimeLowerings/tainted/bytestostring` | 51.20 ns ± 31 % to 358.80 ns ± 7 % | 43.42 ns ± 45 % to 361.55 ns ± 6 % |
| `RuntimeLowerings/tainted/stringtorunes` | 186.4 ns ± 16 % to 1 067.0 ns ± 5 % | 159.0 ns ± 15 % to 1 081.5 ns ± 4 % |
| `SmallStringBytes/tainted` | 11.48 ns ± 21 % to 440.50 ns ± 11 % | 12.12 ns ± 4 % to 432.90 ns ± 4 % |
| Micro, `concat`: off, then live tainted | 61.34 ns ± 4 %, 594.7 ns ± 2 % | 71.88 ns ± 1 %, 802.6 ns ± 1 % |
| Micro, `bytestostring`: off, then live tainted | 33.09 ns ± 2 %, 294.2 ns ± 1 % | 40.84 ns ± 1 %, 386.0 ns ± 1 % |
| `Fmt/string-and-number` | 375.2 ns ± 13 % to 2 132.0 ns ± 13 % | 354.9 ns ± 10 % to 2 117.0 ns ± 4 % |
| `Fmt/quoted` | 613.7 ns ± 11 % to 16 225.5 ns ± 2 % | 615.7 ns ± 3 % to 16 380.5 ns ± 1 % |
| `StringsAndBytes/builder` | 196.3 ns ± 20 % to 2 596.5 ns ± 12 % | 171.3 ns ± 17 % to 2 411.0 ns ± 2 % |
| `StringsAndBytes/replace` | 428.8 ns ± 16 % to 7 792.0 ns ± 8 % | 379.4 ns ± 8 % to 7 945.5 ns ± 1 % |

A runtime operation on a tainted input costs about 250 ns to 1 100 ns more. The
formats and the `strings` calls that change the bytes of the value (`%q`, `%x`,
`ReplaceAll`, `ToUpper`) cost more: 7 µs to 16 µs for one call.

### Tainted SQL sink

Raw files: `<tool>/overhead-on-steady/comparison.txt`. Each iteration is one
traced request with one query. The query has the given number of request values.

| Workload | Orchestrion | otelc |
|---|---|---|
| `SQLSink/clean` | +189.13 % (23.61 µs ± 5 % to 68.27 µs ± 8 %) | +173.21 % (25.34 µs ± 8 % to 69.24 µs ± 1 %) |
| `SQLSink/parts-1` | +407.20 % (24.56 µs ± 10 % to 124.56 µs ± 8 %) | +406.54 % (24.47 µs ± 4 % to 123.95 µs ± 2 %) |
| `SQLSink/parts-10` | +550.51 % (35.40 µs ± 8 % to 230.29 µs ± 8 %) | +554.96 % (35.30 µs ± 6 % to 231.18 µs ± 1 %) |
| `SQLSink/parts-64` | +868.84 % (86.57 µs ± 12 % to 838.73 µs ± 5 %) | +903.90 % (85.16 µs ± 4 % to 854.91 µs ± 1 %) |

`SQLSink/clean` has 10 tainted request headers and a query with no request
data: its cost is the labels of the request, with no finding. The values come
from separate headers. A request value with more than about 36 tainted parts
(for example a query string with 40 parameters) gets a label with no source,
and the finding then names fewer parts.

### Comparison of exposed memory with its snapshot

Raw files: `<tool>/overhead-on-steady/comparison.txt`. The control is an empty
call (about 3.6 ns), so the result is the absolute time of the woven variant.

| Buffer | Orchestrion | otelc |
|---|---|---|
| 4 KiB | 2.794 µs ± 2 % | 3.901 µs ± 1 % |
| 64 KiB | 23.107 µs ± 1 % | 44.530 µs ± 1 % |

### Counts of the runtime operations and of `io.ReadAll`

Raw files: `<tool>/overhead-off/comparison.txt` and
`<tool>/overhead-on-steady/comparison.txt`, woven column.
`RuntimeLoweringsCounted` runs the operations of `RuntimeLowerings` with the
count of the hook calls on.

| Line of the woven variant | Orchestrion | otelc |
|---|---|---|
| Off: `concat`, without and with the count | 67.35 ns ± 3 %, 67.76 ns ± 5 % | 83.61 ns ± 1 %, 84.46 ns ± 1 % |
| On: `concat`, without and with the count | 101.65 ns ± 16 %, 100.65 ns ± 6 % | 111.15 ns ± 14 %, 106.45 ns ± 15 % |
| On: `growbuf`, without and with the count | 36.59 ns ± 4 %, 39.53 ns ± 4 % | 36.97 ns ± 29 %, 40.28 ns ± 3 % |

The count shows no cost that is larger than the intervals. For `io.ReadAll`,
no workload runs with the count off, so the cost of the count alone is not
measured. The `ReadAll` rows give the cost of the whole woven path against the
control: `ReadAll/clean` above (on), and `ReadAll/tainted` (1.524 µs ± 15 % to
4.388 µs ± 6 % with Orchestrion, 1.489 µs ± 13 % to 4.302 µs ± 6 % with otelc).
With taint tracking off, the woven `ReadAll` is faster than the control
(-9.99 % and -6.47 %).

The `ReadAll/tainted` lines of this run understate the cost of complete labels.
In this run, the workload did all the iterations of a sample in one request. A
request keeps the copy of the labelled bytes that the application can write for
its first 64 KiB only. After about 20 iterations, the label of each read was
partial: the bytes had taint, with no copy and no source. The workload now does
16 iterations in each request, and it fails when a label is not complete.

### Counts of dropped labels

The counts are always on. In the groups `steady` and `memory`, no label was
dropped, so these runs include the cost of counters that do not move. The run
with dropped labels is `TaintBurst` below. The cost of the count alone cannot be
separated from these runs.

### Garbage collection

Raw files: `<tool>/overhead-on-memory/comparison.txt`.

| Workload | Orchestrion | otelc |
|---|---|---|
| `FullGC/tainted-0`: a collection with 100 000 live objects | +1.83 % (1.879 ms to 1.913 ms) | +1.61 % (1.863 ms to 1.893 ms) |
| `FullGC/tainted-25`: the same, 1 object in 4 labelled | +9.02 % (1.885 ms to 2.055 ms) | +9.03 % (1.868 ms to 2.037 ms) |
| `AllocationChurn/tainted-0`: the collection of 1 024 dead objects | No measurable difference | No measurable difference |
| `AllocationChurn/tainted-25`: the same, 1 object in 4 labelled | No measurable difference | No measurable difference |

For `FullGC/tainted-25`, the median of the woven variant is 0.17 ms above the
median of the control. This difference is for the whole woven variant: the
woven `tainted-0` line is also above its control (0.03 ms), so it is not the
cost of the labels alone.

### Clear hook, worst case for one span

Raw files: `<tool>/micro/summary.txt`. `SweepHookDeadSpan` sweeps one span with
1 024 dead labelled objects.

| Tool | Time |
|---|---|
| Orchestrion (Intel Xeon 6973P-C) | 27.25 µs ± 2 % |
| otelc (AMD EPYC 7763) | 16.82 µs ± 2 % |

The goal for this hook was 20 µs at most. One of the 2 runs is above it. The 2
runs are on different processors, so this is not a difference between the tools.

### The 3 cases of the check

Raw files: `<tool>/micro/summary.txt`.

| Case | Orchestrion: 16 B, 4 KiB, 1 MiB | otelc: 16 B, 4 KiB, 1 MiB |
|---|---|---|
| A clean object | 8.683 ns, 6.981 ns, 9.028 ns | 14.05 ns, 12.51 ns, 14.06 ns |
| A clean slice of a tainted object | 24.90 ns, 24.19 ns, 24.14 ns | 36.01 ns, 36.19 ns, 36.19 ns |
| A tainted slice, with its ranges | 65.02 ns, 69.37 ns, 66.48 ns | 110.3 ns, 110.5 ns, 110.6 ns |

The check reads the labels of 1 byte of the object. Its cost stays small for
the 3 sizes that are tested: the 3 lines of one case differ by 5 ns at most
with Orchestrion, and by 2 ns at most with otelc. Some of these differences are
larger than the intervals (for example a clean object with Orchestrion:
6.981 ns ± 0 % for 4 KiB, and 9.028 ns ± 0 % for 1 MiB), so this report does
not say that the size has no effect. `Set` is 415.0 ns ± 7 %
(Orchestrion) and 424.4 ns ± 33 % (otelc). `Copy` is 619.2 ns ± 16 % and
652.0 ns ± 7 %.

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
| Requests that report the SQL injection (`findings/op`) | 0.0017 ± 0 % (17 of 10 000) | 0.0017 ± 0 % |
| Dropped labels for each request (`taint-drops/op`) | 9.890 ± 3 % | 7.998 ± 2 % |
| Taint memory lost for each request (`taint-lost-bytes/op`) | 3.652 KiB ± 5 % | 5.750 KiB ± 3 % |
| Time of one request | 14.15 µs to 47.64 µs | 18.62 µs to 71.16 µs |

In this workload:

- **Labels are dropped.** The request then has no taint, and the SQL sink
  reports nothing. This is a missed detection. It is not a wrong finding.
- **Taint memory is lost.** A record that finds the queue full is not used
  again. Lost taint memory stays lost until the process starts again. At 3.652 KiB
  for each request, the default limit of 64 MiB is used up after about 18 000
  such requests, and the process then accepts no label.
- **The time of the request** (47.64 µs with Orchestrion, 71.16 µs with otelc)
  is not comparable with the time of `TracedRequest` in the group `steady`
  (140.13 µs and 141.94 µs). The 2 runs are on different runners, the group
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
| Wall time | 31.63 s, 82.50 s, 97.06 s | 34.36 s, 48.68 s, 50.53 s |
| CPU time | 120.8 s, 298.4 s, 350.9 s | 123.7 s, 177.1 s, 183.2 s |
| Peak memory of one process | 404.4 MiB, 981.2 MiB, 981.5 MiB | 403.7 MiB, 402.4 MiB, 413.8 MiB |
| Binary size | 21.89 MiB, 22.05 MiB, 22.99 MiB | 21.89 MiB, 21.89 MiB, 22.84 MiB |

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
of the run. The files of `overhead-off-memory` are from run `51024334683`. All
the other files are from run `50842114520`.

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

The numbers come from 2 runs of the workflow
[`Benchmark report`](../../.github/workflows/benchmark-report.yml). The measured
commit is the `revision` line of each `metadata.txt`. It is the merge commit
that GitHub made for the pull request that added this report.

| Run | Suites | Measured commit |
|---|---|---|
| `50842114520` | All the suites but `overhead-off-memory` | `a8dcc6ab12983c104234e80c4c67c06c999e5b7e` |
| `51024334683` | `overhead-off-memory` | `954125dc46026edc4dd42264ee9c5a80da891bff` |

The first commit is a commit of the pull request before its last rebase. The
rebase changed no code that a benchmark runs: the commits that it added below
the pull request change only the CI workflow and a tool for the coverage
report. Between the 2 runs, the pull request added the suite
`overhead-off-memory` and the metric `live-heap-bytes`, and it removed
`FullGC`, `AllocationChurn` and `TaintBurst` from the suite `overhead-off`. So
a new run of `overhead-off` no longer has the lines of these 3 workloads, which
the committed files of `overhead-off` have.

**On CI.** The workflow starts for a pull request that changes
`benchmarks/**`, `_docs/benchmarks/**`, the micro benchmark file or the
workflow file. Each of its 16 jobs (2 tools and 8 suites) uploads its output directory as an artifact
named `benchmark-report-<tool>-<suite>`. A new run of one job measures that
suite again.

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
| `off` | `DD_IAST_ENABLED=true`, `DD_IAST_REQUEST_SAMPLING=100`, `DD_IAST_DEDUPLICATION_ENABLED=false` |
| `on` | The same, and `DD_IAST_TAINT_TRACKING_ENABLED=true` |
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
