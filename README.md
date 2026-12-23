# Datadog IAST for Go

> [!NOTE]
> This project is under active development. The feature coverage is expected
> to significantly evolve, and performance characteristics of the engine are not
> stable yet.

This package provides Datadog-backed instrumentation for Interactive Application
Security Testing of Go applications. It uses `github.com/DataDog/dd-trace-go/v2`
and requires consumer applications to be compiled with a compile-time
instrumentation tool: [Orchestrion] (`github.com/DataDog/orchestrion`) or
[otelc] (`go.opentelemetry.io/otelc`). Both tools give the same detections.

> [!IMPORTANT]
> otelc support requires otelc `v1.3.0` or later.

[Orchestrion]: https://github.com/DataDog/orchestrion
[otelc]: https://github.com/open-telemetry/opentelemetry-go-compile-instrumentation

## Getting Started

These steps add IAST to an application, for all the detections of this module.
Before you start, you need:

- Go 1.26 (`1.26.6` or later) or Go 1.27;
- a Datadog Agent that receives the traces of the application.

You do not change the code of the application: the build tool adds dd-trace-go
to the application and starts the tracer. At the end, the application sends its
findings to Datadog with its traces.

Do the steps for one build tool. Run the commands in the directory that
contains the `go.mod` file of the application. Do not use the same Go build
cache (`GOCACHE`) for the 2 tools.

### With Orchestrion

1. Add Orchestrion to the module. The second command creates the file
   `orchestrion.tool.go`.

   ```console
   go get -tool github.com/DataDog/orchestrion@latest
   go tool orchestrion pin
   ```

2. Add this line to the import list of `orchestrion.tool.go`:

   ```go
   _ "github.com/DataDog/dd-iast-go" // integration
   ```

3. Add this module to the application:

   ```console
   go get github.com/DataDog/dd-iast-go
   go mod tidy
   ```

4. Build the application with Orchestrion:

   ```console
   go tool orchestrion go build -o my-app .
   ```

5. Start the application. `DD_IAST_ENABLED` is `true` by default. For a first
   run, `DD_IAST_REQUEST_SAMPLING=100` makes IAST analyze each request (the
   default is 30 %).

   ```console
   DD_IAST_ENABLED=true DD_IAST_REQUEST_SAMPLING=100 ./my-app
   ```

6. Send a request that runs code with a vulnerability (for example, code that
   calls `md5.Sum`). The trace of the request then has the finding (here, a
   weak hash).

### With otelc

otelc `v1.3.0` or later is necessary.

1. Add otelc to the module:

   ```console
   go get -tool go.opentelemetry.io/otelc/tool/cmd/otelc@latest
   ```

2. Create the file `otel.instrumentation.go`, next to `go.mod`, with this
   content:

   ```go
   //go:build tools

   package tools

   import (
   	_ "github.com/DataDog/dd-iast-go"                                  // IAST rules
   	_ "github.com/DataDog/dd-trace-go/v2/ddtrace/tracer"               // Tracer rules
   	_ "github.com/DataDog/dd-trace-go/v2/instrumentation/appsec/dyngo" // AppSec rules
   )
   ```

3. Add this module to the application:

   ```console
   go get github.com/DataDog/dd-iast-go
   go mod tidy
   ```

4. Build the application with otelc:

   ```console
   go tool otelc go build -o my-app .
   ```

5. Start the application, and send a request, as in steps 5 and 6 for
   Orchestrion.

Taint tracking (SQL injection and command injection) is off by default: see
[Turn It On and Off](#turn-it-on-and-off).

## Taint Tracking

Many of the functionality provided by this module relies on taint tracking:
- values (mostly `string`) obtained from untrusted _sources_ (e.g, HTTP request
  parameters) are _tainted_;
- the _taints_ are propagated as the values are combined or transformed through
  the processing of a request;
- _tainted_ values are _marked_ as they are passed through _sanitization_
  functions, as they can now be _trusted_ for certain specific operations;
- finally, when a _tainted_ value is fed into a dangerous _sink_ (e.g, an SQL
  query execution function), and no corresponding safety _mark_ has been placed,
  a _vulnerability_ is reported.

### Turn It On and Off

Taint tracking is off by default. To turn it on, start the process with these
2 values in its environment:

```console
DD_IAST_ENABLED=true
DD_IAST_TAINT_TRACKING_ENABLED=true
```

`DD_IAST_ENABLED` is `true` by default. The values are read one time, when
the process starts. The log of dd-trace-go then has one of these lines (level
`INFO`): `heap taint tracking: on`, or `heap taint tracking: off (<reason>)`.

To turn it off, start the process again with
`DD_IAST_TAINT_TRACKING_ENABLED=false` (or with no value). The values
`DD_IAST_ENABLED=false` and `DD_IAST_TAINT_MEMORY_LIMIT=0` also turn it off.
The woven code stays in the binary when taint tracking is off. The switch
stops the taint analysis: no value is tainted, and taint tracking reports no
finding. It does not remove all the work of the hooks: see
[Cost](_docs/known-limits.md#cost).

Taint tracking can also stop while the process runs, when one of its checks
fails. The log then has one warning, `heap taint tracking stopped: <reason>`,
and taint tracking stays off until the process starts again.

### What Is Supported

Item | Supported
---|---
Go versions | Go 1.26 (`1.26.6` or later) and Go 1.27. Later versions and gotip are not supported.
Platforms | `linux` and `darwin`, on `amd64` and `arm64`. On the other platforms, and in a build with `-asan` or `-msan`, taint tracking is off.
Build tools | Orchestrion (tested with `v1.15.0`) and otelc (`v1.3.0` or later). In this version, an otelc build fails for an application that is not in this module: see [Known limits](_docs/known-limits.md#platforms-go-versions-and-build-tools).
HTTP servers | The requests that the dd-trace-go HTTP server integration traces (`net/http` and chi are tested).

Sources (the request data that is tainted):

- The `net/http` request: the URI, the path, the query string, the header
  values, the cookies and the body.
- The values that these functions return: `url.Values.Get`, and the `FormValue`,
  `PostFormValue`, `Cookie`, `Cookies`, `CookiesNamed` and `PathValue` methods
  of `*http.Request`.
- The values of a multipart form.
- The route parameters of chi: `chi.URLParam`, `chi.URLParamFromCtx` and the
  `URLParam` method of `*chi.Context`.
- The values that the application gives to `taint.TaintString` and
  `taint.TaintBytes` of the package `github.com/DataDog/dd-iast-go/taint`.

Propagation (the operations that keep the taint):

- Go operations: the concatenation of strings, the conversions between
  `string`, `[]byte` and `[]rune`, the growth of a slice in `append`, and a
  part of a string or of a slice (`s[i:j]`).
- `fmt`: `Sprintf`, `Sprint`, `Sprintln`, `Errorf`, and the `Fprint` functions
  that write to a `strings.Builder` or a `bytes.Buffer`, with the verbs `%s`,
  `%v`, `%q`, `%x` and `%X`.
- `strings`: `Builder` (`Write`, `WriteString`), `Join`, `Repeat`, `Replace`,
  `ReplaceAll`, `ToUpper`, `ToLower` and `Reader`.
- `bytes`: `Buffer` (`Write`, `WriteString`, `ReadFrom`), `Join`, `Repeat`,
  `Replace`, `ToUpper`, `ToLower` and `Reader`.
- `strconv`: the `Quote` and `AppendQuote` functions, and `Unquote`.
- `net/url`: the escape and unescape functions (for example `QueryEscape` and
  `QueryUnescape`).
- Readers: `io.ReadAll`, and `bufio.Reader` (`Read`, `ReadBytes`, `ReadLine`,
  `ReadString`, `Peek`).
- `encoding/json`: see [JSON Request Bodies](#json-request-bodies).

Sinks (the calls that report a vulnerability):

- SQL injection: the `QueryContext`, `ExecContext` and `PrepareContext` methods
  of `*sql.DB`, `*sql.Tx` and `*sql.Conn` of `database/sql`, and the methods
  that call them (for example `Query` and `Exec`).
- Command injection: the `Start` method of `*exec.Cmd` of `os/exec`, and the
  methods that call it (`Run`, `Output` and `CombinedOutput`).

### SQL Sanitizers

A request value that goes through one of these functions gets the SQL injection
_mark_, and a query that contains only marked request data reports no SQL
injection:

Package | Function
---|---
`github.com/lib/pq` | `QuoteIdentifier`, `QuoteLiteral`, `BufferQuoteIdentifier`
`github.com/jackc/pgx/v5` | `Identifier.Sanitize`
`github.com/jackc/pgx/v5/pgconn` | `(*PgConn).EscapeString`

`EscapeString` returns its argument itself when the argument contains no quote.
For a tainted argument, it then returns a copy of the argument that has the
mark (1 allocation), because a mark on the argument would mark the raw value
too.

These functions are tested with `lib/pq` `v1.12.3` and `pgx` `v5.13.0`. Known
limits:

- The mark follows exact copies only (concatenation, `fmt` with `%s`,
  `strings.Builder`, `bytes.Buffer`). A function that changes the bytes of a
  sanitized value (for example `strings.ToUpper`) removes the mark, and the
  query can report a finding that is not a vulnerability.
- The SQL context is not checked. An identifier sanitizer that is used for a
  string literal, or the result of `EscapeString` that is used outside quotes,
  is treated as safe: a vulnerability can be missed.
- When the mark cannot be written (for example when the taint memory is full),
  the whole memory allocation that holds the sanitized value loses its known
  origins, not only the sanitized value. With `BufferQuoteIdentifier`, this
  includes a request value that is already in the buffer. The allocation then
  reads as taint of an unknown origin, not as clean data. This has 2 effects:
  no finding names these bytes, so a vulnerability on them can be missed; and
  when a different value makes a finding for the same query, the evidence
  redacts these bytes.
- With otelc, a driver release that changes the signature of one of these
  functions needs a new release of this module.

### JSON Request Bodies

A value that `encoding/json` decodes from a tainted request body keeps its
taint and its source, with `json.Unmarshal` and with `json.Decoder`. The
[JSON coverage matrix](_docs/json-coverage-matrix.md) gives the result for each
way to read the body. This applies to the 2 implementations of
`encoding/json`: the first one (the default builds with Go 1.26, and the builds
with Go 1.27 that set `GOEXPERIMENT=nojsonv2`), and the second one (the other
builds with Go 1.27), with its packages `encoding/json/v2` and
`encoding/json/jsontext`. A build with Go 1.26 that sets
`GOEXPERIMENT=jsonv2` has the JSON hooks off. Known limits:

- A body that the application reads into memory that it can write (for example
  with `io.ReadAll` or a `bufio.Reader`) keeps its taint for its first 64 KiB.
  The bytes after them give no finding. `json.NewDecoder(r.Body).Decode` has
  no such limit: the decoder reads the body into its own buffer. A reader
  between the body and the decoder (for example `http.MaxBytesReader`) brings
  the limit back for all the bytes that it reads: such a reader can change
  the bytes after the body wrote them.
- With the second implementation, only `json.NewDecoder(r.Body).Decode` reads
  the body into a buffer of its own. `UnmarshalRead` and `UnmarshalDecode` of
  `encoding/json/v2`, a `jsontext.Decoder` of the application, and a
  `json.Decoder` after a call of its `Buffered`, `Token` or `More` method, read
  into memory that the application can get: the limit of 64 KiB applies.
- A JSON string that has bytes of 2 requests, or bytes that no request sent,
  has no taint. One exception: a string with no escape that is decoded into a
  value of type `any` inside a map or a slice (for example in a
  `map[string]any`), or into a map key, keeps the taint of the bytes that the
  current request sent. The second implementation has no such exception.
- A decode into a type that can run code of the application (a type with an
  `UnmarshalJSON` or `UnmarshalText` method, or a type that contains an
  interface, such as `any`) gives a finding only when the bytes of the document
  did not change after they were read, and for the first 64 KiB of tainted
  data of the request. With the second implementation, this is also true for a
  type with an `UnmarshalJSONFrom` method (`json.Number` is one), and for a
  call of `Unmarshal` of `encoding/json/v2` with unmarshal functions in its
  options.
- A document with more than 1 024 types in its destination type is handled as a
  type that can run code of the application.
- Other JSON decoders (packages that are not `encoding/json`) give no finding.
- With a Go version that this module does not know, the JSON hooks are off, and
  a decoded value has taint only when it is a string with no escape that is
  decoded directly from the bytes of the body. The hooks of the second
  implementation know only Go 1.27. With the hooks off, the second
  implementation can give a string that it made for an earlier request to a
  later request that sends the same text: that value gives no finding.

### Known Limits and Cost

- [Known limits](_docs/known-limits.md): the detections that taint tracking
  misses, the known false positives, and what this version does not support.
- [Benchmark report](_docs/benchmarks/taint-tracking-v0.md): the cost in time
  and in memory, with taint tracking off and on.

## Cost Control

Taint tracking has non-trivial associated cost; both in terms of memory and
time. This package makes all efforts possible to minimize the associated
overhead; and a Cost Control Engine is used to ensure the overall operating cost
of IAST in your applications can remain within acceptable parameters. In
particular, taint tracking is subject to a sampling decision.

## Runtime Configuration

Configuration is read from environment variables when the package is initialized.
Malformed values produce a warning and fall back to the documented default.
Integer values outside a documented range are clamped to that range.

Environment variable | Type | Default | Description
---|---|---:|---
`DD_IAST_ENABLED` | Boolean | `true` | Enables IAST.
`DD_IAST_TAINT_TRACKING_ENABLED` | Boolean | `false` | Enables experimental heap taint tracking when IAST is enabled. It taints the `net/http` request data (URI, path, query, header values, cookies, path wildcards and body) of the requests that the dd-trace-go HTTP server integration traces. To turn it off, restart the application with `false`.
`DD_IAST_TAINT_MEMORY_LIMIT` | Non-negative integer in bytes | `67108864` | Limits memory used for heap taint tracking. `0` disables it. Other values are clamped to `1048576`–`1073741824` bytes. Invalid values use the default.
`DD_IAST_REQUEST_SAMPLING` | Integer from `0` to `100` | `30` | Percentage of requests sampled for IAST analysis.
`DD_IAST_MAX_CONCURRENT_REQUESTS` | Non-negative integer | `2` | Maximum number of requests that IAST processes concurrently.
`DD_IAST_VULNERABILITIES_PER_REQUEST` | Integer greater than or equal to `1` | `2` | Maximum number of vulnerabilities reported for one request.
`DD_IAST_DEDUPLICATION_ENABLED` | Boolean | `true` | Enables vulnerability deduplication.
`DD_IAST_REDACTION_ENABLED` | Boolean | `true` | Enables sensitive data redaction.
`DD_IAST_REDACTION_NAME_PATTERN` | `regexp` regular expression | Sensible built-in pattern | Pattern used to identify source names that must be redacted; matched without regard to case.
`DD_IAST_REDACTION_VALUE_PATTERN` | `regexp` regular expression | Sensible built-in pattern | Pattern used to identify source values that must be redacted; matched without regard to case.
`DD_IAST_TRUNCATION_MAX_VALUE` | Non-negative integer | `250` | Maximum number of Unicode characters retained before truncating source values, vulnerability evidence, redacted patterns, and individual evidence value parts. It also limits the text of a request body that is kept for a report.
`DD_IAST_MAX_RANGE_COUNT` | Non-negative integer | `10` | Maximum number of tainted parts that one value has in a finding. When a value has more tainted parts, the last permitted part contains all the tainted data after it, and has no source. With `0`, taint tracking reports no finding.
`DD_IAST_TELEMETRY_VERBOSITY` | `OFF`, `MANDATORY`, `INFORMATION`, or `DEBUG` | `INFORMATION` | Sets IAST telemetry verbosity.
`DD_IAST_DB_ROWS_TO_TAINT` | Non-negative integer | `1` | Not implemented: database rows are not a taint source, and this variable has no effect.
`DD_IAST_STACK_TRACE_ENABLED` | Boolean | `true` | Includes stack traces in vulnerability reports.

> [!NOTE]
> Boolean values are parsed using [`strconv.ParseBool`](https://pkg.go.dev/strconv#ParseBool),
> which accepts the following values:
> - Truthy: `1`, `t`, `T`, `TRUE`, `true`, `True`
> - Falsy: `0`, `f`, `F`, `FALSE`, `false`, `False`

## Vulnerability Types

Name | Severity | Implemented
---|---|:---:
Admin console active | Low | :x:
Code injection | High | :x:
Command injection | Critical | :white_check_mark: `github.com/DataDog/dd-iast-go/iast/injection/command` [^taint-tracking]
Default application deployed | Low | :x:
Default HTML escape invalid | High | :x:
Directory listing leak | High | :x:
Email HTML injection | Medium | :x:
Hardcoded password | High | :x:
Hardcoded secrets | High | :x:
Header injection | High | :x:
HSTS header missing | Low | :x:
Insecure auth protocol | Medium | :x:
Insecure cookies | Low | :x:
Insecure JSP layout | Medium | :x:
LDAP injection | High | :x:
MongoDB injection | Critical | :x:
No `HttpOnly` cookie | Low | :x:
No `SameSite` cookie | Low | :x:
Path traversal | High | :x:
Reflection injection | Medium | :x:
Server-side request forgery | Critical | :x:
Session rewriting | Medium | :x:
Session timeout | Low | :x:
SQL injection | Critical | :white_check_mark: `github.com/DataDog/dd-iast-go/iast/injection/sql` [^taint-tracking]
Stacktrace leak | Medium | :x:
Template injection | High | :x:
Trust boundary violation | High | :x:
Untrusted deserialization | Medium | :x:
Un-validated redirect | High | :x:
Verb tampering | High | :x:
Weak cipher | Medium | :white_check_mark: `github.com/DataDog/dd-iast-go/iast/crypto/cipher`
Weak hash | Medium | :white_check_mark: `github.com/DataDog/dd-iast-go/iast/crypto/hash`
Weak randomness | Low | :x:
`X-Content-Type-Options` header missing | Low | :x:
`X-XSS-Protection` header disabled | Low | :x:
XPath injection | High | :x:
Cross-Site Scripting | High | :x:

[^taint-tracking]: This detection needs taint tracking, which is off by default. It
    reports findings only when `DD_IAST_TAINT_TRACKING_ENABLED=true`.
