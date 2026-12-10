# CodeQL: stop alerts on code that is vulnerable on purpose

## Summary

- **Decision:** replace the CodeQL default setup with a CodeQL workflow in the repository. The Go analysis builds only the root module (`go build ./...`). CodeQL then does not see the nested test modules (`_integration/`, `benchmarks/overhead/`).
- **Ask:** approve this design. It needs 1 action that the team cannot do: a repository administrator must disable the CodeQL default setup (about 2 minutes, in the repository settings).
- **Main risk:** the `Default Branch` ruleset blocks a merge when CodeQL results are missing or contain a high-severity alert. The switch must follow the order in "Rollout", or open pull requests cannot merge.

## Problem

The repository contains code that is vulnerable on purpose, to prove that the IAST product reports it. CodeQL reports this code. Each alert needs a manual dismissal.

The problem is larger than noise: the `Default Branch` ruleset has a `code_scanning` rule (tool CodeQL, threshold "high or higher"). An open alert of high severity in test code blocks the merge of its pull request. Alert 26 (`go/sql-injection` in `_integration/otelc/internal/sentinel/http.go`) blocks pull request 119 in this way today.

## Facts (measured with CodeQL 2.27.6, the version that GitHub uses on this repository)

1. CodeQL does not analyse `_test.go` files for Go (documented default). Thus only non-test files matter.
2. All non-test files that are vulnerable on purpose are in nested Go modules: `_integration/otelc/` (8 files analysed today) and `benchmarks/overhead/` (2 files analysed today). The default setup analyses them because its automatic build finds each `go.mod` file in the repository.
3. `paths-ignore` has **no effect** for Go. Test on `main`: with `paths-ignore` for `_integration` and `benchmarks` (3 pattern forms), the analysis still reports the 2 `go/weak-cryptographic-algorithm` results in `_integration/otelc/internal/suite/cipher.go`.
4. A manual build of the root module works. Test on `main` with `go build ./...` as the build command:

| | Automatic build (today) | Manual build of the root module |
| --- | --- | --- |
| Root module files analysed | 35 | 35 (the same files) |
| `_integration/` and `benchmarks/` files analysed | 10 | 0 |
| Results in test modules | 2 | 0 |
| Results in product code (`internal/config/config.go`) | 3 | 3 |

## Options

| Option | Result | Decision |
| --- | --- | --- |
| A. Default setup + configuration file (repository property `github-codeql-config-file`) with `paths-ignore` | Does not work: fact 3. Also needs an administrator. | Rejected |
| B. Workflow in the repository + `paths-ignore` | Does not work: fact 3. | Rejected |
| C. Workflow in the repository + manual build of the root module | Works: fact 4. No new dependency. | **Selected** |
| D. Workflow in the repository + a filter on the result file (third-party action) | Works by path, but adds a third-party action to a security workflow, and needs a path list. | Rejected: new dependency for no gain against C |
| E. `query-filters` to disable rules | Disables the rule for product code also. | Rejected: loses real signal |

Reason for C: it is the only option that works with no new dependency, and its rule is structural. CodeQL analyses what the root module builds. New test code is excluded with no configuration change when it obeys the rule below.

## Design

### The rule

Code that is vulnerable on purpose must be in a `_test.go` file, or in a Go module that is not the root module. The repository already obeys this rule. `CONTRIBUTING.md` and `AGENTS.md` get 1 short paragraph that states it, with the reason.

### The workflow: `.github/workflows/codeql.yml`

- Triggers: `pull_request`, `merge_group`, `push` to `main`, and 1 weekly `schedule`. `merge_group` is necessary because `main` uses a merge queue and the ruleset needs CodeQL results.
- Permissions: `contents: read` at the top; `security-events: write` on the job only.
- 1 job with a matrix of 2 languages, the same as today:
  - `actions`: build mode `none`.
  - `go`: build mode `manual`. Steps: checkout, `actions/setup-go` (version from `go.mod`), `github/codeql-action/init`, `go build ./...` in the repository root, `github/codeql-action/analyze`.
- Query suite: the default suite (no `queries` key). This keeps the same rules as today.
- Each action is pinned to a commit SHA with a version comment, as in `ci.yml`. Dependabot already updates the actions.
- The `go` build step has a comment that gives the reason: only the root module is built, so that CodeQL does not analyse the nested test modules.
- No separate CodeQL configuration file. The exclusion is the build step, and 1 file is easier to read than 2.

### Constraints

- **Isolation:** the change touches only the new workflow and 2 documentation files. No product code changes.
- **Compatibility:** the analysis categories stay `/language:go` and `/language:actions`. GitHub thus keeps the alert history, and closes alerts 22, 23 and 26 as fixed when their files leave the analysis.
- **Coverage limit (accepted):** a product file that the root `go build ./...` does not compile on Linux is not analysed. This is the same as today (11 root files with build constraints are not analysed today).
- **Out of scope:** the `go/incorrect-integer-conversion` alerts in product code.

### Rollout (order is mandatory)

1. The squad opens the pull request. While the default setup is on, GitHub rejects the upload from the new workflow. The job log still shows the analysis result.
2. A repository administrator disables the default setup: Settings → Advanced Security → CodeQL analysis → "Switch to advanced" (or "Disable CodeQL").
3. The squad runs the CodeQL job of the pull request again. The upload succeeds. The squad does the checks below.
4. The pull request merges.
5. Each open pull request takes `main` (merge or rebase) to get the workflow. Before that, its new commits get no CodeQL result and the ruleset blocks its merge.

### Recovery

If the new workflow fails after the merge: the administrator enables the default setup again (2 minutes), and the squad reverts the pull request. The state is then the same as today.

## Acceptance criteria and checks

| # | Criterion | Kind of check | Check |
| --- | --- | --- | --- |
| 1 | Vulnerable code in a nested module opens no alert | Integration (CodeQL run on the pull request) | The Go analysis of the pull request head has 0 results with a path below `_integration/` or `benchmarks/`. On `main`, the same check gives 2 results today. |
| 2 | Product code is still analysed | Integration (same run) | The same analysis still has the 3 `go/incorrect-integer-conversion` results in `internal/config/config.go`. |
| 3 | Alert 26 closes with no manual dismissal | Integration (after pull request 119 takes `main`) | `gh api repos/DataDog/dd-iast-go/code-scanning/alerts/26` gives `state: fixed`. |
| 4 | The configuration is in the repository, with the reason | Review | The workflow file has the comment on the build step; `CONTRIBUTING.md` and `AGENTS.md` state the rule. |
| 5 | The merge queue is not blocked | Integration | The workflow has the `merge_group` trigger, and the pull request merges through the queue. |
