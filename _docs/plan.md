# Plan: build an otelc application that is outside this module

## Summary

- **Outcome:** 1 PR with 2 commits of code: first the test module and its CI job (they fail with otelc), then the fix (they pass).
- **Base:** branch `romain.marcadier/taint-tracking-benchmark-report`. The branch of this PR is `romain.marcadier/otelc-build-outside-module`.
- **Main risk:** the program of the test module reads findings from trace payloads with public packages only. Step 1 has a check that proves that the program fails when no tool instruments it.
- The approved proposal document (`_docs/design.md` in this PR) has the decisions and their reasons. This plan does not repeat them.

## Step 1: commit `test(otelc): build an application outside this module`

New module `_integration/outside`:

| File | Content |
|---|---|
| `go.mod`, `go.sum` | `module example.com/outside`, the same `go` line and the same versions as `_integration/otelc/go.mod` for the shared dependencies, `replace github.com/DataDog/dd-iast-go => ../..`, and the 2 `tool` lines (Orchestrion, otelc) |
| `otel.instrumentation.go` | `//go:build tools`; imports `github.com/DataDog/dd-iast-go`, and the 2 dd-trace-go rule packages that `_integration/otelc/otel.instrumentation.go` imports |
| `orchestrion.tool.go` | `//go:build tools`; imports `github.com/DataDog/orchestrion` and `github.com/DataDog/dd-iast-go` |
| `main.go` | The program below. It imports no package of `github.com/DataDog/dd-iast-go` |

The program:

1. Starts a local HTTP server that acts as the trace agent. `/info` announces `/v0.4/traces` and `span_meta_structs: false`. `/v0.4/traces` keeps each request body.
2. Calls `tracer.Start` with the URL of this agent.
3. Starts a second local HTTP server with 1 handler. The handler calculates `md5.Sum` of a fixed value, then calls `ExecContext(r.Context(), "SELECT "+r.URL.Query().Get("q"))` on a `sql.OpenDB` connector that does nothing.
4. Sends 1 request with a `q` value, calls `tracer.Stop`, then reads the kept payloads and looks for the finding types in the value of the span tag `_dd.iast.json`.
5. Exit code 0 only if `WEAK_HASH` is found, and `SQL_INJECTION` is found if and only if `DD_IAST_TAINT_TRACKING_ENABLED` is `true`. In the other cases it prints what is missing or not expected, and exits with 1.

CI and lists of modules:

| File | Change |
|---|---|
| `.github/workflows/ci.yml` | New job `outside-module`: matrix `tool: [otelc, orchestrion]`, `go: [oldstable, stable]`; uses `./.github/actions/setup-go-tool` with `scope: outside`; working directory `_integration/outside`. Steps: (a) `go tool "${TOOL}" go build -o "${RUNNER_TEMP}/outside" .` (b) run it (c) run it with `DD_IAST_TAINT_TRACKING_ENABLED=true` |
| `.github/workflows/ci.yml` | `outside-module` is added to `needs` and to the condition of `green-ci`; `_integration/outside` is added to the `golangci-lint` matrix |
| `.github/dependabot.yml` | `/_integration/outside` is added to the `gomod` directories |
| `CONTRIBUTING.md` | The build and run commands of the new module, after the commands of the setups; the new module in the `golangci-lint` loop |
| `LICENSE-3rdparty.csv` | Only if the job `validate-licenses` asks for a row |

Checks at this commit (local, each tool with its own `GOCACHE`):

| Check | Command, in `_integration/outside` | Expected |
|---|---|---|
| The otelc build fails before the fix | `go tool otelc go build -o /tmp/outside-otelc .` | exit 1, output contains `use of internal package github.com/DataDog/dd-iast-go/internal/taint/heapranges not allowed`. Keep the output for the hand-off |
| Orchestrion builds and detects | `go tool orchestrion go build -o /tmp/outside-orch .`, then the 2 runs | exit 0 for the build and for the 2 runs |
| The program fails with no tool | `go build -o /tmp/outside-plain . && /tmp/outside-plain` | the build passes, the run exits with 1 (no `WEAK_HASH`) |
| Lint | `golangci-lint run ./...` | no finding |

## Step 2: commit `fix(otelc): do not import an internal package in the application`

| File | Change |
|---|---|
| `internal/taint/heapranges/otelc.yml` | Rules `runtime_code` and `package_code`: `path: github.com/DataDog/dd-iast-go`; `file: internal/taint/heapranges/runtime_inject.go` and `file: internal/taint/heapranges/heapranges_inject.go`. A comment above each rule gives the reason (otelc imports `path` in the application; an application cannot import an `internal` package) |
| `internal/taint/heapranges/otelc.yml` | `version: v1.3.0`, with the license header and the comment about the minimum version that `internal/build/otelc.yml` has |
| `doc.go` (new, root) | License header, a package comment, `package ddiast`. No import, no code. The comment says that the otelc rules use this package as the `path` of the files that they add |
| `_integration/otelc/selftest_test.go` | `"doc.go"` is added to the list of root files that `TestHooksInstalledSelfTest` copies |

Checks at this commit (local):

| # | Acceptance criterion | Command | Expected |
|---|---|---|---|
| 1 | An otelc application outside the module builds | in `_integration/outside`: `go tool otelc go build -o /tmp/outside-otelc .` | exit 0 |
| 2 | It detects | `/tmp/outside-otelc`, then `DD_IAST_TAINT_TRACKING_ENABLED=true /tmp/outside-otelc` | exit 0 for the 2 runs |
| 3 | Orchestrion is not changed | the Orchestrion build and the 2 runs of step 1 again; `go generate ./internal/taint/heapranges/...` then `git diff --exit-code` | exit 0; no diff |
| 3 | The existing tests pass | `go test ./...`; in `_integration/otelc`: `go tool otelc go test . ./internal/... ./internal/testdata/sentinel`, and the same with `orchestrion`; in each of the 2 setups: `go tool otelc go test ./...`; `scripts/otelc-test.sh` | all pass |
| 5 | The rule version is consistent | `grep -L '^version: v1.3.0' $(git ls-files '*otelc.yml')` | prints nothing |
| — | No private identifier | `git diff 281cac29 -- . ':!_docs' \| grep -nE '^\+.*(ROMAIN-[0-9]+\|APPSEC-[0-9]+)'` | prints nothing |

Criterion 4 (the failure cannot come back) is the first check of step 1 with the checks 1 and 2 of step 2, and the job `outside-module` in `green-ci`.

## Step 3: leave draft and join the stack (1 push wave)

1. Delete `_docs/design.md` and `_docs/plan.md` in 1 commit. Mark the PR ready.
2. PR description: WHY before WHAT, about 300 words. It says that no code is copied from PR #39, #52 or #58. It gives the output of the failed otelc build of step 1.
3. Link the PR into the GitHub stack, between the benchmark report PR (#144) and the documentation PR (#145).
4. Rebase the branch of #145 (`romain.marcadier/taint-tracking-docs`) onto this branch with `jj rebase`. In #145, remove the 2 texts about this failure: the note in the "Build tools" row of `README.md`, and the first limit under "Platforms, Go versions and build tools" of `_docs/known-limits.md`. Check that no other text of #145 refers to them (`grep -rn 'use of internal package' README.md _docs`).
5. Push the 2 branches in the same wave.

Checks after the push:

| Check | Expected |
|---|---|
| `gh pr checks <this PR> --required` and the 4 runs of `outside-module` | pass. The Builder does not wait for CI: the leader does the readiness check |
| `gh pr diff <this PR> --name-only` | no file below `_docs/` |
| `gh pr view 145 --json baseRefName` | `romain.marcadier/otelc-build-outside-module` |

## If a check gives a different result

- The program cannot read the findings with public packages only: stop and report. Do not import an `internal` package of this module, and do not change the module path.
- A test that is not in this plan fails after step 2: report the test and its output. Do not change other rules.
