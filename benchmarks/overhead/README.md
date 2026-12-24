# IAST Runtime Overhead Benchmarks

This package compares identical workloads compiled normally and with
`dd-iast-go` woven by Orchestrion or by otelc. Its runner measures the runtime
overhead (the default suite) and the cost of the build (the suite `build`).

## Run

From the repository root:

```console
go -C benchmarks/overhead run ./runner
```

The benchmarks are a separate Go module with their own integration set. The
runner does these steps:

1. It copies this module into two isolated source trees: control and IAST.
2. It removes the `dd-iast-go` integrations from the control tree. The control
   tree keeps the `dd-trace-go` integrations. The IAST tree keeps all the
   integrations.
3. It uses `go mod edit` to replace `github.com/DataDog/dd-iast-go` with the
   current repository.
4. It builds both trees with the selected tool (`-tool`). The integrations of
   each tool are in its tool file: `orchestrion.tool.go` for Orchestrion, and
   `otel.instrumentation.go` for otelc. With otelc, it also reads the otelc
   build report, to make sure that otelc built both variants and that only the
   IAST variant has the `dd-iast-go` rules.
5. It validates both variants.
6. It runs independent processes, in alternating control and IAST order.
7. It writes `control.txt`, `iast.txt`, `comparison.txt`, and `metadata.txt`
   to a temporary directory. Use `-outputdir` to keep them at a known path.

Useful controls use the same names as `go test` where the concepts overlap:

| Flag | Default | Purpose |
|---|---:|---|
| `-tool` | `orchestrion` | Build tool: `orchestrion` or `otelc` |
| `-taint` | `off` | Taint tracking mode: `off`, `on` or `sampled-out` (see below) |
| `-group` | `steady` | In the modes `off` and `on`, the group of workloads: `steady`, `memory`, or `burst` (mode `on` only) |
| `-count` | `10` | Independent process samples per variant |
| `-benchtime` | `500ms`, or the length of the group in mode `on` | Go benchmark duration or iteration count per workload |
| `-cpu` | `1` | One fixed positive `GOMAXPROCS` and `-test.cpu` value |
| `-bench` | the workloads of the mode and the group | Benchmark selection expression |
| `-suite` | `overhead` | `overhead` (runtime overhead) or `build` (cost of the build) |
| `-builds` | `3` | In the suite `build`, the number of builds of each variant |
| `-outputdir` | temporary | Artifact directory |

Unlike `go test -count`, every runner sample starts a fresh process so global
IAST state cannot survive between repetitions. The runner's `-cpu` flag accepts
one positive integer, not a comma-separated list.

For a quick smoke run:

```console
go -C benchmarks/overhead run ./runner -count=2 -benchtime=100ms
```

To build the variants with otelc:

```console
go -C benchmarks/overhead run ./runner -tool=otelc
```

Compare the results of the two tools only as two separate comparisons
(control versus IAST for each tool). Do not compare the absolute numbers of the
two tools:

- dd-trace-go does not have otelc rules for `net/http` yet. The otelc variants
  do not trace `net/http`, so `HTTPRoundTrip` does less work with otelc.
- otelc and Orchestrion must not share a Go build cache. The runner gives otelc
  a separate cache: the `OTELC_TEST_GOCACHE` directory (an absolute path) or,
  by default, the Go build cache directory with a `-otelc` suffix.

## Taint tracking modes

The library reads the taint tracking switch and the request sampling rate one
time at start-up, so one process measures one mode. The runner gives the same
settings to the control and to the IAST variant.

| Mode | Settings | Workloads |
|---|---|---|
| `off` (default) | Taint tracking off | The workloads of the group `steady` or `memory`. This measures the woven hooks with the gate off. |
| `on` | `DD_IAST_TAINT_TRACKING_ENABLED=true`, all requests sampled | The workloads of the group |
| `sampled-out` | `DD_IAST_TAINT_TRACKING_ENABLED=true`, `DD_IAST_REQUEST_SAMPLING=0` | The request workloads: no request makes a label, so the other workloads measure nothing in this mode |

In modes `on` and `sampled-out`, the validation of the IAST variant fails when
taint tracking is not active (for example on a platform with no support). In
mode `on`, it also fails when the request workloads report no SQL injection.

```console
go -C benchmarks/overhead run ./runner -group=memory
go -C benchmarks/overhead run ./runner -taint=on
go -C benchmarks/overhead run ./runner -taint=on -group=memory
go -C benchmarks/overhead run ./runner -taint=on -group=burst
go -C benchmarks/overhead run ./runner -taint=sampled-out
```

### Why the tainted workloads run in batches

The runtime keeps one record for each labelled object. When a labelled object
dies, or when a write changes its label, the runtime puts the old record in a
queue of 1 024 entries for each processor. One worker takes back the memory of
the queued records every 10 ms. A record that finds the queue full is lost: its
memory is not used again until the process ends.

A benchmark loop frees records much faster than this. In a loop of traced
requests with no pause, about 3 % of the requests keep their taint, and the
process accepts no label after some thousands of requests. Such a loop measures
the cost of a dropped label, not the cost of taint.

So in mode `on`, each workload that makes labels runs its timed loop in
batches:

- A batch frees 512 records at most (half of one queue).
- Between 2 batches, with the timer stopped, the workload collects the dead
  objects, sleeps 10 ms, and waits until the runtime has no record to take
  back. The control variant does the collection and the sleep, and not the
  last wait: it has no label record.
- The workload reports `taint-drops/op` and `taint-lost-bytes/op`, and it
  fails when one of them is not 0.

With the waits, the run time of a workload depends on the number of records
that it frees, not on the speed of its operation. So a sample in mode `on` is a
fixed number of iterations:

| Group | Workloads | Default `-benchtime` |
|---|---|---|
| `steady` | All the workloads, but the 2 groups below | `2000x` |
| `memory` | `FullGC`, `AllocationChurn` | `50x` |
| `burst` | `TaintBurst` | `10000x` |

A batch starts after a pause, so its first operations run with a colder CPU
cache than in a loop with no pause. Both variants have this effect.

### Why the memory workloads run alone

The groups also apply in mode `off`, with samples of 500 ms: `steady` (the
default) and `memory`. `TaintBurst` runs only in mode `on`.

`FullGC` and `AllocationChurn` time a garbage collection, and the time of a
collection follows the live heap of the process. After the other workloads,
the woven process keeps more live memory than the control: 1.6 MB to 3.7 MB
against 1.1 MB, in one measurement on a developer machine (darwin/arm64). In a
process that ran all the workloads, the 2 memory workloads then show a
difference that is not a cost of the collection of their objects. Alone, the 2
variants start with the same live heap (1.11 MiB and 1.12 MiB on a CI runner).
Each of the 2 workloads reports it as `live-heap-bytes`: compare 2 results only
when this value is similar.

## Build suite

```console
go -C benchmarks/overhead run ./runner -suite=build
```

The suite builds the benchmark binary 3 times (`-builds`) in 3 ways: with no
tool (`plain.txt`), with the tool and no `dd-iast-go` (`control.txt`), and with
the tool and `dd-iast-go` (`iast.txt`). `comparison.txt` compares the 3
variants. Each build writes one result line with:

- `ns/op`: the wall time of the build command;
- `cpu-ns/op`: its user and system CPU time;
- `peak-rss-bytes`: the largest resident memory of one process of the build
  (the build command, or a child process that it waited for). This is not the
  sum of the processes that run at the same time;
- `binary-bytes`: the size of the test binary.

Each build has a new empty Go build cache, which the runner removes after the
build: a cold cache is the worst case, and the only state that is the same for
each run. With a tool, the measure includes the build of the tool itself, as
the first build of a user does. A cold cache is 1 to 2 GB, and the runner stops
before a build when the disk has less than 5 GB free.

## Micro benchmarks of the taint store

The benchmarks of the taint store need test controls that only their package
can import, so they are in the root module and the runner does not start
them. They measure the runtime string and slice operations in the 4 states of
the gate (off, armed, live with clean inputs, live with tainted inputs), the
check of an object, `Set`, `Copy`, and the sweep of a span of dead labelled
objects. From the repository root, with Orchestrion:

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

There are 2 commands for each tool. `Set`, `Copy` and `SweepHookDeadSpan` stop
the timer and force a pass of the runtime worker in each iteration, so a sample
of 1 second of timed work is millions of passes. They run a fixed number of
iterations (`-benchtime=20000x`). The first command has samples of 200 ms: the
operations on a tainted input collect the dead objects between their batches,
and a sample of 1 second of timed work is about 10 seconds of run time.

## Workloads

- `Health` and `RequestProcessing` are realistic control workloads. Until HTTP
  taint aspects exist, they primarily reveal fixed weaving overhead.
- `HTTPRoundTrip` runs request processing through an `httptest` server and
  client. With Orchestrion, the `dd-trace-go` `net/http` integration traces it
  in both variants. With otelc, nothing traces it: dd-trace-go does not have
  otelc rules for `net/http` yet.
- `WeakHashNoActiveSpan` measures a concrete IAST sink including creation and
  completion of the orphan vulnerability span used without an application span.
- `WeakHashActiveSpan` measures reporting into an active request span. Its mock
  tracer is reset after every operation, bounding retained spans independently
  of benchmark length.
- `WeakCipherNoActiveSpan` measures the corresponding orphan-reporting path for
  the instrumented DES constructor.
- `WeakCipherActiveSpan` measures DES reporting within an active request span.
- `RequestProcessingParallel` reports aggregate throughput under controlled
  contention. Its `ns/op` should not be interpreted as individual request
  latency.
- `RuntimeLowerings` measures the string and slice operations that the woven
  runtime hooks intercept (concatenation, byte and rune conversions, slice
  growth). Its `tainted` sub-benchmarks run the same operations on an input
  with a label, when taint tracking is on.
- `RuntimeLoweringsCounted` runs the operations of `RuntimeLowerings` in a
  request, with the count of the hook invocations on (the `DEBUG` telemetry
  verbosity). Its inputs are clean: it measures the count, not the
  propagation. The count needs taint tracking, so in mode `off` it is the same
  workload as `RuntimeLowerings`.
- `Fmt` measures `fmt.Sprintf` with the formats that the `fmt` hooks handle (a
  copy of a string, a padding, `%q` and `%x`). The hooks make
  `(*buffer).write` and `(*buffer).writeString` of `fmt` too large for the
  compiler to inline, so this workload shows a cost also with the gate off.
- `StringsAndBytes` measures the calls that the `strings` and `bytes` hooks
  handle (writes to a `strings.Builder` and to a `bytes.Buffer`, `strings.Join`,
  `strings.ReplaceAll` and `strings.ToUpper`). The hooks make
  `(*Builder).Write` and `(*Builder).WriteString` of `strings`, and
  `(*Buffer).Reset` and `(*Buffer).Truncate` of `bytes`, too large for the
  compiler to inline, so this workload shows a cost also with the gate off.
- `TracedRequest` is one request of a small web service: a handler that is
  wrapped with `httptrace.WrapHandler` reads a query parameter, a form value
  and a header, builds a SQL query from them and runs it on a `database/sql`
  driver that does nothing. The handler is wrapped explicitly, so both tools
  trace it: this is the workload to compare mode `on` with mode `sampled-out`.
  In mode `on`, it also reports `taint-labels/op`: an estimate of the label
  records that one request makes. It is the change of the bytes of the records
  during one request, divided by the size of the smallest record (128 bytes).
  It is not a count of the entries of the queue of the runtime.
- `SQLSink` is one traced request with one query. The query has 1, 10 or 64
  request values (`parts-N`), or only constant text (`clean`). 10 is the
  default limit of ranges in a report. Each value comes from its own header: a
  request value that has more than about 36 tainted parts (a query string with
  many parameters) gets a label with no source.
- `SnapshotCheck` reads the ranges of a labelled buffer of 4 KiB or 64 KiB that
  the application can write, with the function that the SQL sink uses. The
  label of such a buffer has a copy of its bytes, and the read compares the
  buffer with the copy.
- `FullGC` (group `memory`) is one `runtime.GC()` with 100 000 live objects of
  64 bytes. `tainted-25` labels 1 object in 4. The objects are made one time,
  before the timed part.
- `AllocationChurn` (group `memory`) drops 1 024 objects of 64 bytes and
  collects them. `tainted-25` labels 1 object in 4, so the sweep also frees
  the labels of the dead objects. The objects are made with the timer stopped.
- `TaintBurst` (group `burst`) is the request of `TracedRequest` in a loop
  with no pause. It shows what a process does above the rate of labels that it
  can sustain: `findings/op` is the share of the requests that report the SQL
  injection, `taint-drops/op` is the labels that the process dropped, and
  `taint-lost-bytes/op` is the taint memory that it lost for good. It uses up
  the taint memory of its process, so it runs alone.

Each workload reports `ns/op`, `B/op`, and `allocs/op`. The runner uses
`benchstat` to compare distributions. Prefer its confidence intervals over a
single percentage, and do not compare results collected on different machines.
Shared CI runners are useful for diagnostics but too noisy for hard regression
thresholds; use longer runs on a stable machine when investigating a change.
