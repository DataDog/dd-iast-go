# Plan — revision 2

### Changes from revision 1

- Step 2: the new rule-file comments do not use the words "pseudo-version" or "main branch", so the check for acceptance criterion 2 can stay strict (no match).
- License step (step 5 in revision 1, now step 6): the `go-difflib` row goes after `github.com/planetscale/vtprotobuf` and before `github.com/polyfloyd/go-errorlint`. This is the sorted position.
- New step 4: the check for acceptance criterion 1 also matched 2 old comments (`scripts/otelc-test.sh:120` and `_integration/otelc/internal/suite/suite.go:176`). The plan now updates these 2 comments. The script behavior does not change.
- Step 1 is already done in local commit `7c69d8e741469102f1ba69dbd4ba27e67f113742`. Keep it, and continue from step 2.
- Steps 4 to 6 of revision 1 are now steps 5 to 7.

**Tier:** Small (1 pull request, 7 commits, about 17 files, no production Go code).

## Brief

- **Goal:** do the approved design (`_docs/design.md`, revision 1): all 5 Go modules use `go.opentelemetry.io/otelc v1.3.0`, and the tests show the two-import fix and the PKCS#12 location fix.
- **First action:** on the local commit of step 1 (`7c69d8e7`), do step 2 (the 4 rule files). If you start again from the pull request head, do step 1 first.
- **Main risk:** if step 1 is pushed without step 3, the integration tests fail with `known gap closed`. Push steps 1 to 6 together.
- **Base:** `main` at `caf48b7` (no new commit on `main` when this plan was written). All line numbers are on this commit.

## Approach

The design is approved; this plan does not change its decisions. Each step below is one commit, so that the Reviewer can read the version bump apart from the hand-written changes.

Rejected order: one commit for all changes. Reason: the `go.sum` diffs are large, and they hide the small hand-written changes.

## Labels used in this plan

- `[ci]`: a GitHub Actions check on the pull request head commit must pass.
- `[local]`: the Implementer runs the command and puts the last lines of its output in the reply to the Delivery Lead.
- `[review]`: the Reviewer checks the diff.

These are the same tags as in the design.

## Steps

### 1. Bump otelc in the 5 modules (commit `chore(deps): upgrade otelc to v1.3.0`)

Run from the repository root:

```bash
for m in . _integration/otelc _integration/otelc/setups/hashonly _integration/otelc/setups/rootandhash benchmarks/overhead; do
  (cd "$m" && go get go.opentelemetry.io/otelc@v1.3.0 && go mod tidy) || break
done
```

Files: `go.mod:115`, `_integration/otelc/go.mod:108`, `_integration/otelc/setups/hashonly/go.mod:72`, `_integration/otelc/setups/rootandhash/go.mod:108`, `benchmarks/overhead/go.mod:117`, and the 5 `go.sum` files.

Check before the commit: each `go.mod` diff has only these changes, in the `require` blocks:
- `go.opentelemetry.io/otelc` → `v1.3.0`
- `github.com/bmatcuk/doublestar/v4` → `v4.10.3`
- `github.com/urfave/cli/v3` → `v3.14.0`
- `golang.org/x/mod` → `v0.42.0`
- `golang.org/x/sync` → `v0.24.0`
- `golang.org/x/tools` → `v0.52.0`
- new indirect `github.com/pmezard/go-difflib`

If there is another change, stop and report it to the Delivery Lead. Do not edit `go.mod` or `go.sum` by hand.

### 2. Raise the minimum otelc version in the rule files (commit `fix(otelc): require otelc v1.3.0 in rule files`)

In each file, replace `version: v1.2.1-0` with `version: v1.3.0`, and rewrite the comment above it:

| File | Lines | New comment content |
| --- | --- | --- |
| `iast/crypto/cipher/otelc.yml` | 16-23 | Keep the first 3 sentences ("The minimum version is ... the build fails."), and change "The minimum version is the first one" to "The minimum version is the first tag". Delete the last sentence ("No tagged otelc release ... (see go.mod)."). |
| `iast/crypto/hash/otelc.yml` | 14-20 | Same as above. |
| `instrumentation/spans/otelc.yml` | 13-17 | Keep the first 2 sentences. Replace "A version of otelc that is built from the main branch always passes this check." with "otelc does not do this check when its own version is not a release tag." |
| `internal/build/otelc.yml` | 14-18 | Same change as `instrumentation/spans/otelc.yml`. |

The new comments must not contain the words "pseudo-version", "main branch" or "no tagged" (acceptance criterion 2 searches for them). Reason for the replacement sentence: otelc skips the minimum-version check when its own version is not a release (`CheckVersion` in `tool/internal/rule/file.go` of otelc `v1.3.0`).

Also change `otel.instrumentation.go:18`: `otelc >= v1.2.1-0` → `otelc >= v1.3.0`. Change nothing else in that file.

### 3. Remove the PKCS#12 tripwire (commit `test(otelc): expect original PKCS#12 locations with otelc`)

File: `_integration/otelc/internal/suite/cipher.go`.

1. Delete the comment and the constant at lines 115-132 (`knownOtelcPKCS12Gap`).
2. Delete the `cipherGap` field and its comment (lines 193-195), and the last value (`2` and `1`) of the 2 test cases (lines 197-198).
3. Delete the `gap` field (line 248) and the last value (`2` and `tc.cipherGap`) of the 2 `expected` rows (lines 252-253).
4. Delete the two `if knownOtelcPKCS12Gap && build.Tool() == build.ToolOtelc` blocks (lines 260-263 and 269-273). `wantPath, wantLine := path, want.line` becomes the only expectation for both tools.
5. Remove the `github.com/DataDog/dd-iast-go/internal/build` import from `cipher.go`: the two deleted blocks are its only uses in this file (`grep -n 'build\.'` finds only lines 260 and 269). Then run `go vet ./...` in `_integration/otelc`.

Also edit `_integration/otelc/doc.go:18-23`: delete the "Known difference (temporary)" paragraph and the empty `//` line above it.

### 4. Update 2 old version comments (commit `chore(otelc): update otelc version comments`)

These 2 comments match the check of acceptance criterion 1. Change only the comment text.

| File | Line | Old text | New text |
| --- | --- | --- | --- |
| `scripts/otelc-test.sh` | 120 | `(seen with otelc v1.2.1-0.20261017145842)` | `(seen with otelc versions before v1.3.0)` |
| `_integration/otelc/internal/suite/suite.go` | 176 | `8 kinds in otelc v1.2.1-0:` | `8 kinds in otelc v1.3.0:` |

Reason for the first line: the clean-up in the script stays (design decision 6), but the old version text makes criterion 1 fail. Reason for the second line: otelc `v1.3.0` still has the same 8 rule kinds (`newRule` in `tool/internal/rule/file.go` of otelc `v1.3.0`). If the line wraps differently after the edit, keep the comment lines at 80 columns or less.

The design lists `scripts/otelc-test.sh` as "Not changed". This comment-only edit is necessary for design criterion 1. It does not change the script behavior or design decision 6.

### 5. Update the README (commit `docs: require otelc v1.3.0`)

File: `README.md:14-18`. Replace the `[!IMPORTANT]` block content with: "otelc support requires otelc `v1.3.0` or later." Delete the other sentences of the block.

### 6. Add the license row (commit `chore(license): add go-difflib to LICENSE-3rdparty.csv`)

File: `LICENSE-3rdparty.csv`. Add this row after line 68 (`github.com/planetscale/vtprotobuf`) and before line 69 (`github.com/polyfloyd/go-errorlint`). This is the sorted position: `philhofer` < `pkg` < `planetscale` < `pmezard` < `polyfloyd`.

```
"github.com/pmezard/go-difflib","https://github.com/pmezard/go-difflib","['BSD-3-Clause']","['Patrick Mezard']"
```

After the push, if the "Validate LICENSE-3rdparty.csv" check fails, download its `LICENSE-3rdparty.csv` artifact (`gh run download <run-id> -R DataDog/dd-iast-go -n LICENSE-3rdparty.csv`). Copy the generated go-difflib row, or the full generated file if other rows differ. Amend this commit.

### 7. Run the local checks, then push

1. Run the commands in "Local checks" below. All must pass.
2. Run the `[review]` greps in "Acceptance criteria" below. Each must give the expected output.
3. Push steps 1 to 6 together to the branch of `DataDog/dd-iast-go#111` (`jj git push`, signed commits).
4. Reply to the Delivery Lead with the head SHA, the last lines of each `[local]` command, and the output of each grep.

The workflow step "Remove the design and plan files" removes `_docs/design.md` and `_docs/plan.md` later. This plan does not remove them.

## Local checks

Run from the repository root. About 5 minutes with a warm module cache.

```bash
# Use one build cache for each tool. The two tools must not share a cache.
export OTELC_CACHE="$(go env GOCACHE)-otelc"
export ORCH_CACHE="$(go env GOCACHE)-orchestrion"

# Unit tests with otelc (root module).
OTELC_TEST_GOCACHE="$OTELC_CACHE" scripts/otelc-test.sh -shuffle=on -count=1

# Two-import check and PKCS#12 locations with otelc.
(cd _integration/otelc/setups/rootandhash && GOCACHE="$OTELC_CACHE" go tool otelc go test -shuffle=on -count=1 ./...)
(cd _integration/otelc/setups/hashonly && GOCACHE="$OTELC_CACHE" go tool otelc go test -shuffle=on -count=1 ./...)
(cd _integration/otelc && GOCACHE="$OTELC_CACHE" go tool otelc go test -shuffle=on -count=1 . ./internal/...)

# PKCS#12 locations with Orchestrion.
(cd _integration/otelc && GOCACHE="$ORCH_CACHE" go tool orchestrion go test -shuffle=on -count=1 . ./internal/...)

# Static checks in the 5 modules.
for m in . _integration/otelc _integration/otelc/setups/hashonly _integration/otelc/setups/rootandhash benchmarks/overhead; do
  (cd "$m" && go vet ./... && golangci-lint run ./...) || echo "FAILED: $m"
done
```

If the sandbox blocks the default Go cache, set `OTELC_CACHE` and `ORCH_CACHE` to directories in the working directory.

## Acceptance criteria and checks

Each line maps one criterion of the design (same number) to the check that proves it.

| Design criterion | Tag | Check | Pass when |
| --- | --- | --- | --- |
| 1. No pseudo-version; 5 `go.mod` on `v1.3.0` | `[review]` | `rg -n '4ffef19ce088\|v1\.2\.1-0' --glob '!*.sum' --glob '!_docs/design.md' --glob '!_docs/plan.md'` and `rg -c '^\s+go\.opentelemetry\.io/otelc v1\.3\.0' -g go.mod` | First command prints nothing. Second command prints 5 files, each with count 1. |
| 2. Rule files on `v1.3.0`, no pseudo-version advice | `[review]` | `rg -n '^version:' -g 'otelc.yml'` and `rg -n -i 'pseudo-version\|main branch\|no tagged' -g 'otelc.yml' -g README.md` | First command prints 4 lines with `version: v1.3.0`. Second command prints nothing. |
| 3. Two-import duplicate-rule-loading check | `[local]` `[ci]` | `rootandhash` command in "Local checks"; CI job "Integration Tests (_integration/otelc/setups/rootandhash, otelc)" | Output ends with `ok  github.com/DataDog/dd-iast-go/_integration/otelc/setups/rootandhash`; the CI job is green. |
| 4. PKCS#12 report locations, same for both tools | `[local]` `[ci]` `[review]` | `rg -n 'knownOtelcPKCS12Gap\|cipherGap' _integration/`; the 2 `_integration/otelc` commands in "Local checks"; CI jobs "Integration Tests (_integration/otelc, otelc)" and "Integration Tests (_integration/otelc, orchestrion)" | `rg` prints nothing. `TestSuite/PKCS12` passes with both tools. The diff has no tool-specific branch in the PKCS#12 test. |
| 5. otelc CI checks | `[ci]` | Jobs `test` with `tool: otelc` (including the step "otelc-test.sh rejects package arguments"), the 4 otelc "Integration Tests" jobs, the step "Build and run cmd/app" (otelc), "Benchmarks (otelc)" | All green on the head commit. |
| 6. Orchestrion CI checks | `[ci]` | Job `test` with `tool: orchestrion`, "Integration Tests (_integration/otelc, orchestrion)" with "Build and run cmd/app", "Benchmarks (orchestrion)" | All green on the head commit. |
| 7. License, lint, coverage | `[ci]` | "Validate LICENSE-3rdparty.csv", "Linter & Formatting", all `golangci-lint` jobs, "Code Coverage Report" | All green on the head commit. |
| 8. No tool-file change, no generated files | `[review]` | `git diff --stat origin/main -- '*otel.instrumentation.go'` and `git diff --name-only origin/main \| rg 'otelc\.runtime\.go\|\.otelc-build/'` | The first command shows only `otel.instrumentation.go` (root), with 1 comment line. The second command prints nothing. |

Get the CI results with one command: `gh pr checks 111 -R DataDog/dd-iast-go`.

## Review requirements

- The Reviewer checks each `[review]` row above and that each `[ci]` row is green on the head commit.
- The Reviewer checks that the `go.mod` diffs contain only the changes listed in step 1.
- The Reviewer checks that the PKCS#12 test expects the same path and line for both tools.
- No adversarial review is necessary: the design classifies the change as a dependency bump that the existing tests cover for both tools.

## Risks

| Risk | Step that reduces it |
| --- | --- |
| The tripwire fails the integration tests. | Step 3 is pushed with step 1 (step 7). |
| `go mod tidy` adds an unexpected change. | Step 1 has a list of expected changes, and it stops on any other change. |
| The license row is not the row that the CI check generates. | Step 6 copies the generated row from the CI artifact. |
| CI uses Go `oldstable` (1.26); the design probe used Go 1.27.4. | Criteria 5 and 6 run on the CI Go version. otelc `v1.3.0` requires Go 1.26.0 or later. |
| Open pull requests `DataDog/dd-iast-go#93` and `DataDog/dd-iast-go#100` change `_integration/otelc/internal/suite/*.go`. | This plan does not change CI files. The pull request that merges second updates its branch. |

## Out of scope

- Build-system compatibility (Jira `APPSEC-70850`).
- `otelc pin` and `opentelemetry-go-compile-contrib` instrumentations.
- Changes to the behavior of `scripts/otelc-test.sh` (step 4 changes 1 comment only), and changes to `.github/workflows/ci.yml`, `.github/dependabot.yml` and `.ddla-overrides`.
- The otelc system-test weblog.
