# CodeQL: stop alerts on code that is vulnerable on purpose

## Summary

- **Decision:** keep the CodeQL default setup. Move the test code that is vulnerable on purpose into a package below a `testdata` directory, and import it only from `_test.go` files. CodeQL then does not analyse it.
- **Ask:** approve this design. No administrator action is necessary.
- **Main risk:** the exclusion is a behavior of the CodeQL automatic build that the CodeQL documentation does not promise. A later CodeQL version can change it. The recovery is then the workflow option in "Options" (option C).

## Problem

The repository contains code that is vulnerable on purpose, to prove that the IAST product reports it. CodeQL reports this code. Each alert needs a manual dismissal.

The problem is larger than noise: the `Default Branch` ruleset has a `code_scanning` rule (tool CodeQL, threshold "high or higher"). An open alert of high severity in test code blocks the merge of its pull request. Alert 26 (`go/sql-injection` in `_integration/otelc/internal/sentinel/http.go`) blocks pull request 119 in this way today.

## Facts (measured with CodeQL 2.27.6, the version that GitHub uses on this repository)

All tests use the automatic build, as the default setup does, on `main`. Today the analysis gives 2 `go/weak-cryptographic-algorithm` results in `_integration/otelc/internal/suite/cipher.go`, and 3 `go/incorrect-integer-conversion` results in product code.

| # | Test | Results in test code | Results in product code |
| --- | --- | --- | --- |
| 1 | `paths-ignore` for `_integration` and `benchmarks` (3 pattern forms) | 2 (no effect) | 3 |
| 2 | Move the full test module below a `testdata` directory (`_integration/` → `testdata/`) | 2 (no effect) | 3 |
| 3 | Move only the package: `internal/suite` → `internal/testdata/suite`; only `_test.go` files import it | **0** | 3 |
| 4 | Same as 3, plus 1 non-test file that imports the package | 2 (no effect) | 3 |
| 5 | Workflow in the repository that builds only the root module | **0** | 3 |

What the tests show:

- CodeQL does not analyse `_test.go` files (documented default).
- CodeQL finds each `go.mod` file in the repository, also below `testdata` (test 2). In each module, it analyses the packages that `./...` selects, and the packages that these import.
- `./...` does not select a package below a `testdata` directory (Go rule). Thus CodeQL analyses such a package only when a non-test file imports it (tests 3 and 4).

## Options

| Option | Result | Decision |
| --- | --- | --- |
| A. Default setup + `paths-ignore` (repository property `github-codeql-config-file`) | Does not work: test 1. | Rejected |
| B. Default setup + `testdata` package | Works: test 3. No configuration, no administrator action, no new workflow to maintain. Depends on a behavior that is not documented. | **Selected** |
| C. Workflow in the repository + build of the root module only | Works: test 5. Needs an administrator to disable the default setup, a mandatory rollout order, and 1 more workflow to maintain. | Fallback, if B stops working |
| D. Filter on the result file (third-party action) | Needs option C first, and adds a dependency. | Rejected |
| E. `query-filters` to disable rules | Disables the rule for product code also. | Rejected |

Reason for B: it is the smallest change that works, and it keeps the setup that GitHub maintains. Its weakness (behavior not documented) has a cheap detection and a tested fallback: if a later CodeQL version analyses `testdata` packages, the alerts come back on the next pull request, and option C is ready.

## Design

### The rule

Code that is vulnerable on purpose must be in one of these 2 locations:

1. a `_test.go` file;
2. a package below a `testdata` directory, which only `_test.go` files and other `testdata` packages import.

`CONTRIBUTING.md` and `AGENTS.md` get 1 short paragraph that states the rule and its reason (CodeQL, and the ruleset that blocks a merge).

### The change

- Move `_integration/otelc/internal/suite/` to `_integration/otelc/internal/testdata/suite/`. The import path becomes `github.com/DataDog/dd-iast-go/_integration/otelc/internal/testdata/suite`.
- Update the 3 importers (`_integration/otelc/weakhash_test.go`, `setups/hashonly/setup_test.go`, `setups/rootandhash/setup_test.go`) and each text reference to the old path (`doc.go`, `CONTRIBUTING.md`, `AGENTS.md`, workflows, scripts).
- The embedded fixtures (`suite/testdata/*.p12`) move with the package. The `//go:embed` path is relative, so it does not change.
- No change to product code, to the CodeQL setup, or to the repository settings.

Not moved: `_integration/otelc/cmd/app/main.go` and `benchmarks/overhead/runner/main.go`. CodeQL analyses them today and reports nothing. They follow the rule only if they later get code that is vulnerable on purpose.

### Constraints

- **Isolation:** only the `_integration/otelc` module and documentation change.
- **Tools that use `./...`:** `go vet ./...`, `go build ./...` and `golangci-lint` no longer select the moved package by pattern. The tests still compile it, because the `_test.go` files import it. The plan must add the package path explicitly to the lint command of the module, so that lint coverage stays the same.
- **Compatibility with open pull requests:** the open pull requests 106, 114, 118 and 119 change `internal/suite`. After this change merges, they must take `main` (git follows the rename). Pull request 119 must also put its new package `internal/sentinel` below `internal/testdata/`. This closes alert 26.
- **Out of scope:** the `go/incorrect-integer-conversion` alerts in product code.

### Rollout

1 pull request, no order constraint. The default setup analyses the pull request itself, which gives the proof before the merge.

### Recovery

Revert the pull request. If a later CodeQL version starts to analyse `testdata` packages, apply option C.

## Acceptance criteria and checks

| # | Criterion | Kind of check | Check |
| --- | --- | --- | --- |
| 1 | Vulnerable code in a `testdata` package opens no alert | Integration (CodeQL default setup run on the pull request) | The alert list for the pull request ref has no alert with a path below `_integration/`. On `main`, the same list has alerts 22 and 23. |
| 2 | Product code is still analysed | Integration (same run) | The alert list for the pull request ref still has alerts 10, 11 and 12 (`internal/config/config.go`). |
| 3 | The end-to-end tests still run and pass | Integration (CI) | The CI jobs that run `_integration/otelc` with the 2 tools pass, and the test count of the suite is the same as on `main`. |
| 4 | Lint coverage of the moved package stays | Integration (CI) | A lint error that is added to the moved package for the test makes `golangci-lint` fail (checked 1 time locally, not committed). |
| 5 | The rule is written, with its reason | Review | `CONTRIBUTING.md` and `AGENTS.md` state the rule. |
| 6 | Alert 26 closes with no manual dismissal | Integration (after pull request 119 takes `main` and moves `internal/sentinel`) | `gh api repos/DataDog/dd-iast-go/code-scanning/alerts/26` gives `state: fixed`. This check is done on pull request 119, not on the pull request of this change. |
