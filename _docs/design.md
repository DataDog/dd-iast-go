# Build an otelc application that is outside this module

## Summary

- **Outcome:** an application in a module outside `github.com/DataDog/dd-iast-go` builds with otelc again, with taint tracking on and off.
- **Decision:** the 2 otelc file rules of `internal/taint/heapranges` name the root package of the module as their `path`, and not the `internal` package. The 2 injected files do not move.
- **Protection:** a new test module with a path outside this module, and 1 CI job that builds and runs it with otelc and with Orchestrion.
- **Main risk:** the fix uses a `file` value with a directory (`internal/taint/heapranges/runtime_inject.go`). otelc `v1.3.0` permits this, but its documentation does not show it. The new CI job fails if a later otelc version refuses it.
- **Size of the change:** 2 changed lines of rules, 1 new file of 2 lines of code, 1 changed line in 1 test, 1 new test module, 1 CI job.

## Problem

`go tool otelc go build` fails for each application whose module path is not below `github.com/DataDog/dd-iast-go/`:

```
otelc.runtime.go:11:8: use of internal package github.com/DataDog/dd-iast-go/internal/taint/heapranges not allowed
```

The failure does not depend on taint tracking: an application that uses only the weak hash detection also fails.

**Cause.** otelc adds a file `otelc.runtime.go` to the main package of the application. This file has 1 blank import for the `path` of each file rule (`add_file`) that matched. otelc has no option to prevent this import (`tool/internal/setup/inject.go`, function `hookPackagePaths`). The 2 file rules of `internal/taint/heapranges/otelc.yml` (`runtime_code` and `package_code`) have `path: github.com/DataDog/dd-iast-go/internal/taint/heapranges`. Go refuses an import of an `internal` package from a different module. The tool file `otel.instrumentation.go` loads these rules for every application.

**Why CI did not see it.** Each otelc test module has a path below `github.com/DataDog/dd-iast-go/`, and Go permits the `internal` import there.

## Decision 1: the file rules name the root package

| Rule | Field | Before | After |
|---|---|---|---|
| `runtime_code`, `package_code` | `path` | `github.com/DataDog/dd-iast-go/internal/taint/heapranges` | `github.com/DataDog/dd-iast-go` |
| `runtime_code` | `file` | `runtime_inject.go` | `internal/taint/heapranges/runtime_inject.go` |
| `package_code` | `file` | `heapranges_inject.go` | `internal/taint/heapranges/heapranges_inject.go` |

The root directory has only 2 files with the `tools` build constraint, so the root package cannot be imported today. A new file `doc.go` (`package ddiast`, a package comment, no import, no code) makes it a package that an application can import.

**Reason.** `path` must be a package that an application outside the module can import, and `file` must be below the directory of that package (otelc refuses `..`). The root directory is the only directory that is not `internal` and that contains `internal/taint/heapranges`. So this is the only option that does not move the injected files.

**Checked on a copy of the repository (Go 1.27.5, otelc `v1.3.0`, darwin/arm64):**

| Check | Result |
|---|---|
| Module `example.com/otelcoutside`, before the change | fails with the error above |
| Same module, after the change, `go tool otelc go build` | exit 0 |
| The application runs, taint tracking off | log: `heap taint tracking: off (taint tracking disabled)` |
| The application runs, `DD_IAST_TAINT_TRACKING_ENABLED=true` | log: `heap taint tracking: on` |
| Same module, `go tool orchestrion go build` | exit 0 |
| `setups/hashonly` and `setups/rootandhash` with otelc | pass. The import of the root package does not load the rules of other detections |
| `_integration/otelc` with otelc (`. ./internal/... ./internal/testdata/sentinel`) | passes after the test change below |
| `scripts/otelc-test.sh` (the unit tests with otelc) | passes: 14 packages, 0 failures |
| `go generate` in `internal/taint/heapranges` | `orchestrion.yml` does not change |

**No effect on the linked code.** `internal/taint/heapranges` stays in each application: `iast/crypto/hash`, `instrumentation/spans` and `instrumentation/stdlib` import it. So `doc.go` needs no import.

**1 existing test changes.** `TestHooksInstalledSelfTest` (`_integration/otelc/selftest_test.go`) copies a fixed list of root files to a temporary module. The list gets `doc.go`. Without it, the nested build fails with `build constraints exclude all Go files`.

### Options that were not selected

| Option | Why not |
|---|---|
| Move the 2 injected files to a new public package (for example below `instrumentation/`) | The generator and 6 test files read these files from `internal/taint/heapranges`. The move changes about 12 references and gives a public package that contains only runtime internals. More rework for the same result |
| Move `internal/taint/heapranges` out of `internal` | All its exported functions become a public API of the module |
| A rule that adds a file with no import in the application | otelc `v1.3.0` does not have this. It needs a change in otelc and a new release |
| A copy of the 2 files in a public package, with a test that compares them | 2 copies of about 5 000 lines |

## Decision 2: 1 test module outside this module, 1 CI job

**New module** `_integration/outside`, module path `example.com/outside`, with `replace github.com/DataDog/dd-iast-go => ../..`. Its Go code imports only public packages (dd-trace-go and the standard library), as a real application does. It has 1 tool file for otelc and 1 for Orchestrion.

**The program** (`main` package) does this:

1. It starts a local HTTP server that acts as the trace agent, and starts the tracer with the URL of this server.
2. It starts a local HTTP server with 1 handler. The handler calculates an MD5 hash and runs `ExecContext` with a query that contains a request parameter, on a `database/sql` connector that does nothing.
3. It sends 1 request to the handler, then stops the tracer.
4. It reads the trace payloads that the agent received. It exits with 0 only if:
   - a `WEAK_HASH` finding is there; and
   - a `SQL_INJECTION` finding is there when `DD_IAST_TAINT_TRACKING_ENABLED=true`, and is not there when taint tracking is off.

**Reason for a program, not a Go test:** the acceptance criterion names `go tool otelc go build`. A program is also what a user builds.

**New CI job** `outside-module` in `.github/workflows/ci.yml`, with the matrix `tool: [otelc, orchestrion]` and `go: [oldstable, stable]` (4 runs, linux/amd64). Steps: build with `go tool <tool> go build`, run with taint tracking off, run with `DD_IAST_TAINT_TRACKING_ENABLED=true`. The job is added to `needs` and to the condition of `green-ci`, so that a failure blocks a merge.

**Reason for Orchestrion in the matrix:** the acceptance criterion "Orchestrion is not changed" asks that the same application builds with Orchestrion. The cost is 2 more runs of about 2 minutes.

**The lists of modules get the new module:** the `golangci-lint` matrix of `ci.yml`, `.github/dependabot.yml`, `LICENSE-3rdparty.csv` (if the license check lists it), and the `golangci-lint` loop of `CONTRIBUTING.md`.

## Decision 3: the rule version becomes `v1.3.0`

`internal/taint/heapranges/otelc.yml:1` declares `version: v1.2.1-0`. The 12 other rule files declare `v1.3.0`. This is a defect of consistency, with no effect today: the tool file always loads the other core rules, so otelc already refuses a version below `v1.3.0`. The line becomes `version: v1.3.0`, and the file gets the license header and a comment as the other rule files have. **Reason:** 1 line, no risk, and the declared minimum is then the tested version.

## Constraints

- **Compatibility:** no public API is removed. 1 public import path is added: `github.com/DataDog/dd-iast-go` (an empty package). The tool files of applications already import this path with the `tools` constraint, so no application changes.
- **Isolation:** the change is in the otelc rules only. The Orchestrion rules (`orchestrion.yml`, generated) do not change.
- **Taint tracking stays off by default.**
- **Rollout and recovery:** no flag. To go back, revert the commit; the build failure of outside applications then returns.
- **Stack:** 1 new PR between the benchmark report PR and the documentation PR. The documentation PR is rebased onto it in the same wave, and its 2 texts about this failure are removed.
- **Clean-room:** no code is copied from PR #39, #52 or #58.

## Acceptance criteria

| # | What must be true | Kind of check |
|---|---|---|
| 1 | An otelc application outside the module builds | CI job `outside-module` (otelc): `go tool otelc go build` in `_integration/outside`, exit 0 |
| 2 | It detects | Same job: the program exits with 0 with taint tracking off (weak hash finding, no SQL injection finding) and with `DD_IAST_TAINT_TRACKING_ENABLED=true` (both findings) |
| 3 | Orchestrion is not changed | CI job `outside-module` (orchestrion): same build and same 2 runs. The existing jobs `test`, `integration`, `sentinel` and `race` pass with both tools. The generated Orchestrion rules have no diff (job `generated-template`) |
| 4 | The failure cannot come back | The commit that adds the module and the job comes before the commit of the fix. At the first commit, the commands of the job fail with `use of internal package` (the Builder runs them locally and gives the output). At the second commit, the job passes in CI. The job is in `green-ci` |
| 5 | The rule version is consistent | `grep -L '^version: v1.3.0' $(git ls-files '*otelc.yml')` prints nothing |

**Reason for criterion 4 with a local run:** a push of a commit that fails on purpose costs 1 more signed push and 1 more CI run of the stack. The local run uses the same commands as the job.

## Not in this change

- The otelc unit test script (`scripts/otelc-test.sh`) is not changed.
- No change to how otelc builds with only the `vendor` directory (a known limit).
