# Plan: keep code that is vulnerable on purpose out of the CodeQL analysis

## Summary

- **Outcome:** 1 pull request moves `_integration/otelc/internal/suite/` to `_integration/otelc/internal/testdata/suite/`, and writes the rule in the contributor documentation. The CodeQL default setup does not change.
- **Ask:** approve this plan.
- **Main risk:** low. A trial of the move on a copy of `main` already passes: the end-to-end tests pass with the 2 tools (orchestrion: 57 passed tests before and after), and the 2 setup modules pass.

All paths below are relative to `_integration/otelc/`, unless they start at the repository root.

## Steps

### Step 1: move the package

1. Move the directory `internal/suite/` to `internal/testdata/suite/`, with its `testdata/*.p12` fixtures. The package name stays `suite`.
2. Replace the import path `github.com/DataDog/dd-iast-go/_integration/otelc/internal/suite` with `github.com/DataDog/dd-iast-go/_integration/otelc/internal/testdata/suite` in:
   - `weakhash_test.go`
   - `setups/hashonly/setup_test.go`
   - `setups/rootandhash/setup_test.go`
   - `internal/testdata/suite/suite.go` (constant `pkgPath`)
3. Run `go mod tidy` in the 3 modules (`.`, `setups/hashonly`, `setups/rootandhash`). No change to `go.mod` or `go.sum` is expected.

### Step 2: remove the package pattern that now selects nothing

After the move, `./internal/...` selects no package (Go does not select `testdata` directories with a pattern), and Go prints a warning. The tests of the module are all in its root package, so `.` is sufficient. Replace `. ./internal/...` with `.` in:

- `.github/workflows/ci.yml` (2 lines `packages: . ./internal/...`)
- repository root `CONTRIBUTING.md` (2 commands)
- `doc.go` (1 comment)
- `internal/testdata/suite/suite.go` (1 error message)

### Step 3: keep the lint coverage of the moved package

`golangci-lint run` uses `./...` by default, and `./...` no longer selects the moved package (measured: a lint error in the moved package gives "0 issues"). An explicit package path works (measured: the same error gives 4 issues).

In `.github/workflows/ci.yml`, job `golangci-lint`, add to the `golangci-lint` step:

```yaml
args: ${{ matrix.module == '_integration/otelc' && './... ./internal/testdata/suite' || '' }}
```

Add a comment above it: `./...` does not select packages below `testdata`, so the package is named explicitly.

If the repository root `CONTRIBUTING.md` gives a local lint command for each module, add the explicit path for `_integration/otelc` there also.

### Step 4: write the rule

1. Repository root `CONTRIBUTING.md`: add 1 short section, "Code that is vulnerable on purpose", with this content:
   - Such code must be in a `_test.go` file, or in a package below a `testdata` directory that only `_test.go` files and other `testdata` packages import.
   - Reason: CodeQL does not analyse these locations. In other locations, CodeQL opens an alert, and a high-severity alert blocks the merge of the pull request.
   - A new `testdata` package must be added to the `args` of the `golangci-lint` job (step 3).
2. Repository root `AGENTS.md`: add the same rule in 2 or 3 lines, with a link to the `CONTRIBUTING.md` section.
3. Update the old path `_integration/otelc/internal/suite` to the new path in the repository root `CONTRIBUTING.md`, `AGENTS.md` and `iast/AGENTS.md`, and the text `internal/suite` in `doc.go`.

### Step 5: finish the pull request

1. Search for remaining references: `grep -rn 'internal/suite' . --exclude-dir=.git --exclude-dir=.jj --exclude-dir=_docs` must print nothing.
2. Delete `_docs/design.md` and `_docs/plan.md` from the branch.
3. Rewrite the pull request description for the delivered change (why first, then what), and mark the pull request ready for review.

## Local checks before the push

Run in `_integration/otelc/`, and compare each count of passed tests with the same command on `main`:

| Command | Expected |
| --- | --- |
| `go tool orchestrion go test -count=1 -v .` | passes; 57 passed tests, as on `main` |
| `go tool otelc go test -count=1 -v .` | passes; same count as on `main` |
| `go tool otelc go test -count=1 ./...` in `setups/hashonly` and in `setups/rootandhash` | passes |
| `golangci-lint run ./... ./internal/testdata/suite` | 0 issues |
| Same lint command with a temporary lint error in the moved package (do not commit it) | fails |

## Acceptance criteria and checks

| # | Criterion | Check | When |
| --- | --- | --- | --- |
| 1 | Vulnerable code in a `testdata` package opens no alert | `gh api 'repos/DataDog/dd-iast-go/code-scanning/alerts?ref=refs/pull/123/head'` lists no alert with a path below `_integration/`. On `main`, the list has alerts 22 and 23. | After the CodeQL run on the pull request |
| 2 | Product code is still analysed | The same list still has alerts 10, 11 and 12 (`internal/config/config.go`). | Same run |
| 3 | The end-to-end tests still run and pass | CI is green, and the local counts of passed tests are the same as on `main` (table above). | Before the push, and in CI |
| 4 | Lint coverage of the moved package stays | The temporary lint error makes the lint command fail (table above). The CI job `golangci-lint (_integration/otelc)` is green and its log shows the 2 package arguments. | Before the push, and in CI |
| 5 | The rule is written, with its reason | The pull request diff has the new section in `CONTRIBUTING.md` and the rule in `AGENTS.md`. | Code review |
| 6 | Alert 26 closes with no manual dismissal | `gh api repos/DataDog/dd-iast-go/code-scanning/alerts/26` gives `state: fixed`. | Not in this pull request: after pull request 119 takes `main` and moves `internal/sentinel` below `internal/testdata/` |

If check 1 fails (CodeQL on GitHub still reports the moved package), the design decision is wrong for the hosted analysis. The work then stops, and the issue goes back to the design step with the fallback (a CodeQL workflow that builds only the root module).

## After the merge

The open pull requests 106, 114, 118 and 119 change the moved package. Each of them must take `main`. The owner of pull request 119 gets a note with the rule, so that `internal/sentinel` moves below `internal/testdata/`.
