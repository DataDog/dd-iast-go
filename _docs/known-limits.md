# Known limits of taint tracking

This file lists the known limits of taint tracking in this version. The
[README](../README.md#taint-tracking) says how to turn taint tracking on, and
what is supported.

How to read this file:

- Most limits are missed detections: a vulnerability that gives no finding. A
  line that says "false positive" is a finding that is not a vulnerability.
- The headings [Telemetry](#telemetry) and [Cost](#cost), and some lines of
  [Platforms, Go versions and build tools](#platforms-go-versions-and-build-tools),
  are not about detections: they give the limits of the telemetry, and costs.
- No known limit reports data that a different request sent. In one case, bytes
  that are equal in 2 requests keep their source: see the line about a write
  of the same bytes in
  [Limits of the evidence and of the source of a finding](#limits-of-the-evidence-and-of-the-source-of-a-finding).
- Tainted data can have an _unknown source_. Such data starts no finding. When
  a different value starts a finding for the same query or command, the
  evidence hides the data with an unknown source (`*`).

## Missed detections: copies that have no hook

Taint is a label on memory. An operation keeps the taint only when it has a
hook (see the list in the [README](../README.md#what-is-supported)).

- `copy`, `make` followed by `copy`, and the appended part of
  `append(x, y...)`: the copy has no taint.
- A copy into an array on the stack (`var a [64]byte; copy(a[:], s)`), and a
  loop that writes each byte (`b[i] = s[i]`): the copy has no taint.
- Only memory of the Go heap can have taint. A constant string, memory on the
  stack and memory of a user arena (`GOEXPERIMENT=arenas`) have none.
- A standard library package with no hook gives a result with no taint.
  Examples: `encoding/base64`, `encoding/hex`, `unicode/utf8.AppendRune`,
  `compress/gzip`.
- `text/template` and `html/template` have no hook. The output keeps its taint
  when the template writes to a `strings.Builder` or a `bytes.Buffer`. With a
  different writer, the result depends on how that writer copies the bytes.
- `fmt`: `%v` and `%d` of a `[]byte` (the decimal digits of each byte) have no
  taint. `fmt.Append`, `fmt.Appendf` and `fmt.Appendln` have no hook.
- Single bytes and runes have no taint: `WriteByte` and `WriteRune` of
  `strings.Builder` and of `bytes.Buffer`, `string(r)` of a rune, and
  `string(b)` of a slice of 1 byte.
- The result of `strings.Replacer` (`Replace`, and `WriteString` to a
  `strings.Builder` or a `bytes.Buffer`) has an unknown source when the input
  has taint. With a different writer, `WriteString` gives no taint. A replacer
  that changes nothing returns its input, which keeps its sources.
- `strings.Map`, `strings.Title` and `strings.ToUpperSpecial`: each character
  that the mapping function returned has an unknown source, also when it is
  equal to the input character. The text before the first change keeps its
  source. With `bytes.Map`, all the result has an unknown source. This is also
  true for an input with no taint: the evidence of a finding can then hide
  clean text.
- An object larger than 4 GiB − 1 never has taint.
- Each request has an area of 64 KiB for copies of tainted bytes in memory that
  the application can write (for example the result of `[]byte(s)`, or a
  buffer that grew). When the area is full, new taint on such memory has an
  unknown source. A `fmt` buffer or a `strings.Builder` buffer that grows while
  it has taint uses this area. `%q` of a tainted value uses it too.
- A buffer smaller than 16 bytes can share its memory block with a different
  object. It can then lose its source.
- `Reset` and `Truncate` of a `bytes.Buffer` remove the taint of the bytes that
  they drop, also when a different request still uses the same array.

## Missed detections: JSON and readers

The [README](../README.md#json-request-bodies) gives the limits of
`encoding/json`: the limit of 64 KiB for a body that the application reads into
memory that it can write, the types that can run code of the application, the
other JSON decoders, and the Go versions. The
[JSON coverage matrix](json-coverage-matrix.md) gives the measured result for
each way to read a JSON body. Its "safe miss" cells are these 2 cases:

- A compressed body (`gzip.NewReader`, in each column of the matrix): the taint
  is on the compressed bytes. The reader writes the document into new memory,
  which has no taint. This is true for each package below `compress`.
- A second document from the same decoder with `render.DecodeJSON` of
  `github.com/go-chi/render`: the function reads the body to its end for the
  first document, so the second document does not reach the handler.

Other limits of the readers:

- A read of a `bufio.Reader` that goes directly into the destination of the
  application (not through the buffer of the reader), and that writes over a
  part of an old tainted range of that destination: the rest of that old range
  gets an unknown source. The other old ranges of the destination keep their
  source.
- `ReadBytes` of a `bufio.Reader` for a line longer than the buffer of the
  reader: only the last part of the result has taint.
- A reader, or a `Decode` call, whose goroutine changes its request during the
  call: the decoded value has no taint.
- `io.ReadAll` keeps the taint only in a goroutine that has a request, and for
  at most 64 calls at the same time.

## Limits of the evidence and of the source of a finding

- A function that changes bytes (for example `strings.ToUpper`) can make 1
  output byte from input bytes of several sources of 1 request. The evidence
  then names the first of these sources, not all of them. An exact copy keeps
  the source of each byte.
- An output byte that is made from input bytes of 2 requests has an unknown
  source.
- One memory object can have 64 tainted ranges. When an object needs more, its
  first 63 ranges stay, and the rest of the object is 1 range with an unknown
  source. A request value with many tainted parts can reach this limit: each
  parameter that the application reads from a query string uses 2 ranges. As
  an example, in a benchmark of this repository, the parts after about the
  first 36 have no source. This number is not a limit for each query string.
- `DD_IAST_MAX_RANGE_COUNT` (default 10) has 2 effects. First, for one value
  (a query, or one word of a command) that has more tainted ranges than this
  number: the last permitted part contains all the tainted data after it, and
  has an unknown source. A value with a number of ranges that is equal to the
  limit keeps all its sources. Second, for a full command that has more parts
  with a source than this number: each part after the limit stays a separate
  part, and loses its source.
- One request can have 256 source records, and 64 KiB of source names and
  values. After that, a new request value is tainted with an unknown source.
  A source name is cut at 256 bytes.
- A source value in a finding is cut at `DD_IAST_TRUNCATION_MAX_VALUE`
  characters (default 250). For the body, the value is the start of the body.
- One source value (the URI, the path, the query string or a header value)
  that is shorter than 2 bytes or longer than 64 KiB is not tainted. This
  limit does not apply to the reads of the body. A header value longer than
  8 KiB is not tainted.
- Up to 64 header values of a request are tainted, and up to 64 values of a
  multipart form get the multipart source (the other form values keep the body
  as their source). Go gives these values in no fixed order, so the values
  after the limit are not always the same ones.
- A query or a command longer than 64 KiB is fully hidden in the evidence.
- Memory that 2 analyzed requests share (for example a header value that an
  HTTP/2 connection gives to 2 requests) belongs to no request: it has an
  unknown source for the 2 requests.
- When code with no hook changes tainted bytes in memory that the application
  can write, all the tainted range gets an unknown source. A write of the same
  bytes keeps the taint and its source, also when the new bytes come from a
  different request: the finding then shows only bytes that its own request
  also sent. One read compares at most 64 KiB; the bytes after them have an
  unknown source.
- Command injection: the evidence shows the path of the program, then the
  arguments after `Args[0]`. A tainted `Args[0]` that is not the path shows as
  1 more word at the end of the command.
- Redaction: the check for sensitive data reads the stored source value, which
  is cut (see above). The value pattern does not see a secret after the cut.
  When `DD_IAST_REDACTION_ENABLED` is `true`, there are 2 cases. In the first
  case, the source itself matches a redaction rule (its name or its stored
  value matches a pattern): the evidence hides all the parts of that source.
  In the second case, only a part of the evidence starts the redaction (the
  check of the SQL query or of the command finds sensitive text there): the
  evidence hides that part, and the source list hides the value of its
  source. The other parts of that source can stay visible.
- chi: the `URLParam` method of `*chi.Context` has no request context. In a
  goroutine that the handler started, the value keeps the request path as its
  source, with no parameter name. `chi.URLParam` and `chi.URLParamFromCtx` give
  the path parameter in each goroutine. A direct read of `URLParams.Values`
  also keeps the request path as its source.
- A request value that the application reads with no source function (for
  example `r.URL.Query()["k"][0]`, `r.Form["k"]` or `r.Header.Get`) is tainted,
  but its source has no parameter name: it is the query string, the body or
  the header.
- `strconv.Quote` and the `AppendQuote` functions of a text longer than 64 KiB:
  the output for the bytes after the first 64 KiB has an unknown source. With
  `AppendQuote`, at most 3 bytes of the old array of the slice, which
  `strconv` did not write, can also get an unknown source.

## Taint memory and load

- Taint memory has a limit, `DD_IAST_TAINT_MEMORY_LIMIT` (default 64 MiB). When
  much taint is live at the same time, the limit is reached, and new taint is
  dropped. The memory of dead objects is used again. The memory is never given
  back to the operating system: the largest use stays mapped.
- Taint memory can be lost. A record that is freed goes to a queue of 1 024
  entries for each processor, and one worker empties the queues every 10 ms. A
  record that finds its queue full is not used again until the process starts
  again. Lost memory counts in the limit: when the limit is full of lost
  memory, the process drops all new taint. The [benchmark report](benchmarks/taint-tracking-v0.md#rate-of-labels-that-one-process-can-sustain)
  estimates that 1 process sustains about 5 400 tainted requests each second
  for each processor (not measured). In its loop of tainted requests with no
  pause, each request loses about 6 KiB: at this rate, a limit of 64 MiB is
  full after about 11 000 requests. The telemetry shows it:
  `taint.memory.lost_bytes` grows, then `taint.dropped` with `reason:budget`.
- A burst of taint that is faster than the worker (every 10 ms, at most 2 MiB
  of new memory and 1 024 freed records for each processor) drops taint.
- At the start of a process, taint tracking has only its first block of
  memory, until the worker adds more (after 10 ms). A burst of tainted
  requests in that time can use all this memory. The requests are still
  analyzed, but they can lose the taint of data in memory that the application
  can write (for example a body that the application read).
- When no record is free to change the taint of an object, that object stops
  giving findings. When its memory block (objects of 1 size) has no table of
  ranges yet, all the objects of the block stop giving findings, until none of
  them is live.
- A table of ranges (about 4 KiB) stays in memory after the last taint of its
  memory block is removed. The runtime uses it again for the next objects in
  that block, and never frees it.
- No log line says that taint is dropped. Only the telemetry shows it.

## Requests, goroutines and sampling

- Only the requests that the dd-trace-go HTTP server integration traces are
  analyzed (its functions `BeforeHandle` and `StartRequestSpan`). An
  application with no such server gets no taint and no warning: the log only
  says `heap taint tracking: on`.
- A request that is not sampled (`DD_IAST_REQUEST_SAMPLING`, default 30 %), and
  a request above `DD_IAST_MAX_CONCURRENT_REQUESTS` (default 2), is not
  analyzed. Taint tracking analyzes at most 64 requests at the same time, also
  with a larger value.
- A tainted value that is used after its request ended (for example in a
  goroutine that continues after the response) gives no finding.
- A goroutine that the handler starts does not get the request of the handler.
  A sink finds the request from its context argument first, then from its
  goroutine. In such a goroutine, `db.QueryContext(r.Context(), …)` and
  `exec.CommandContext(r.Context(), …).Run()` give a finding, and
  `db.Query(…)` and `exec.Command(…).Run()` do not.
- `url.Values.Get` and the multipart form values find the request from the
  goroutine only. In a goroutine that the handler started, the value keeps the
  query string or the body as its source.
- `taint.TaintString`, `taint.TaintBytes`, `taint.IsTaintedString` and
  `taint.IsTaintedBytes` call the `Value` method of the context that the
  application gives. A panic in that method reaches the caller. In a sink or
  in a source function, such a panic is caught, and it stops taint tracking
  for the process.
- Taint tracking stops for the rest of the process, with one warning
  (`heap taint tracking stopped: <reason>`), in these cases: a panic in its
  own code, a sink hook that does not work at start, and a request span of
  dd-trace-go for a server that has no hook of this module
  (`missing server wrapper`).

## Known false positives

- Data that the application escapes or validates with its own code still gives
  a finding (for example `strings.ReplaceAll(v, "'", "''")`, or a check
  against a list of permitted values). Only the
  [SQL sanitizers](../README.md#sql-sanitizers) of the README mark a value as
  safe, and only for SQL injection.
- A function that changes the bytes of a sanitized value removes its mark (for
  example `strings.ToUpper(pq.QuoteLiteral(v))`): the query gives a finding.
- Command injection has no sanitizer. A tainted argument of a command gives a
  finding, also when the application validated it.

## Not supported in this version

- Database rows are not a source. `DD_IAST_DB_ROWS_TO_TAINT` has no effect.
- The only vulnerability types that use taint tracking are SQL injection and
  command injection.
- SQL sinks: only `database/sql`. A driver that the application uses directly
  (for example the pgx API) has no sink. The methods of `*sql.Stmt` have no
  sink: the query is checked when it is prepared.
- Command sinks: only `os/exec`. `os.StartProcess` and `syscall.Exec` have no
  sink.
- A command with 65 536 arguments or more is not inspected.
- Web frameworks other than `net/http` and chi (for example gin, echo,
  gorilla/mux and httprouter) have no source hook. Their values are tainted
  only when they are a part of the `net/http` request data, and only on a
  server that dd-trace-go traces. A server that does not use `net/http` (for
  example fasthttp or fiber) gives no taint.
- HTTP/2 without TLS (h2c) from `golang.org/x/net/http2`: the body is not a
  source. HTTP/2 of `net/http` is supported.
- The SQL context of a sanitizer is not checked: see
  [SQL Sanitizers](../README.md#sql-sanitizers).

## Platforms, Go versions and build tools

- **otelc: the build of an application fails.** `go tool otelc go build` fails
  for an application whose module path does not start with
  `github.com/DataDog/dd-iast-go/`, also when the application uses only one
  detection of this module and also with taint tracking off:

  ```
  otelc.runtime.go:12:8: use of internal package github.com/DataDog/dd-iast-go/internal/taint/heapranges not allowed
  ```

  Use Orchestrion for such an application.
- otelc does not support a build that has only the `vendor` directory (a build
  with no module cache).
- With otelc, a release of chi, `lib/pq` or `pgx` that changes the signature of
  a function that has a hook needs a new release of this module. The tested
  versions are chi `v5.3.0`, `lib/pq` `v1.12.3` and `pgx` `v5.13.0`.
- With otelc, each goroutine uses more memory, also when taint tracking is
  off: 64 bytes on the measured platform (`darwin` on `arm64` with Go 1.27.5,
  see the
  [benchmark report](benchmarks/taint-tracking-v0.md#size-of-the-goroutine-structure)).
  The number can be different on a different platform. With Orchestrion, the
  size of a goroutine does not change on the tested platforms.
- Taint tracking is off on the platforms that are not `linux` or `darwin` on
  `amd64` or `arm64`, and in a build with `-asan` or `-msan`. The log says
  `heap taint tracking: off (unsupported platform)` (there is no log line on
  `js` and `wasip1`).
- Go 1.25 and older versions are not supported. Go versions after Go 1.27
  (gotip included) are not supported: most groups of standard library hooks
  check the Go version and turn themselves off, with one warning for each
  group
  (`<package> taint propagation disabled: unsupported Go version <version>`).
  The hook of `io.ReadAll` does not check the Go version: it has only its
  check at start. The hooks of `encoding/json/v2` know only Go 1.27.
- The hooks of a standard library package also turn themselves off when the
  fields of a type that they read changed, or when their check at start fails.
  All the functions of that package then lose the taint.
- A new Go version that changes a function or a type that a hook names can
  make the woven build fail, with a compiler error in the package `runtime` or
  in a standard library package.
- When Orchestrion cannot add a hook, it writes a warning and the build
  passes. A check at start then turns taint tracking off, with a log line that
  gives the reason (for example `heap taint tracking: off (not woven)`).
- The woven code stays in the binary when taint tracking is off.

## Telemetry

- `instrumented.sink` counts the sink hooks of SQL injection and command
  injection also when taint tracking is off.
- `instrumented.propagation` adds a fixed number for each package whose hooks
  are in the build. It does not check each function.
- `executed.source` can be too low by 1 in 2 rare cases: a chi function
  (`chi.URLParam` or `chi.URLParamFromCtx`) that gets a request with no route
  context, in a goroutine that has a request; and 4 failed attempts in a row
  to reach the request.
- For a body that taint tracking supports (the request body of `net/http`),
  in a request that is analyzed, `executed.source` counts the first read that
  gives bytes. A body that the application never reads is not counted, with 1
  rare exception: when the memory address of a body that was freed is
  used again for a different body, a read of that body can add 1 count for
  the request of the body that was not read.
- `executed.propagation` (verbosity `DEBUG` only) does not count a `Write` or
  a `WriteString` call on a nil `*strings.Builder`: Go panics, as in a build
  with no hook.
- `executed.tainted` is never sent, and `request.tainted` is always 0.

## Cost

The [benchmark report](benchmarks/taint-tracking-v0.md) gives the measured cost
in time and in memory, with taint tracking off and on. Three facts are useful
to know before you read it. First, when taint tracking is off, most hooks read
one value and return, and a small number of hooks do a little more work (for
example, the hook at the end of a goroutine clears one field). Second, the
hooks make some small functions too large
for the compiler to inline: `(*buffer).write` and `(*buffer).writeString` of
`fmt`, `(*Builder).Write` and `(*Builder).WriteString` of `strings`, and
`(*Buffer).Reset` and `(*Buffer).Truncate` of `bytes`. The calls to these
functions cost more also when taint tracking is off. Third, with taint
tracking on, the hooks have a cost from the start of the process, also for
data with no taint, and a `fmt.Sprintf` with a tainted operand costs about
1.5 µs to 1.8 µs more than in a build with no hook.
