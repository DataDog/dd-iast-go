# Design — revision 1

**Tier:** Small (one pull request, about 15 files, no change to production Go code, no public API change).

## Brief

- **Outcome:** all 5 Go modules of `DataDog/dd-iast-go` use the tagged otelc release `go.opentelemetry.io/otelc v1.3.0` instead of the pseudo-version `v1.2.1-0.20261017145842-4ffef19ce088`.
- **First action:** run `go get go.opentelemetry.io/otelc@v1.3.0 && go mod tidy` in each of the 5 modules.
- **Main risk:** the bump makes one integration test fail on purpose. The test `knownOtelcPKCS12Gap` is a tripwire for the PKCS#12 location fix (otelc PR #1499). The pull request must remove the tripwire in the same change. A local run confirmed this (see "Local evidence").
- **No impact from the contrib split:** no code of this repository imports `go.opentelemetry.io/otelc/pkg/...` or an otelc community instrumentation. Only the `otelc` command is used, through `tool` directives.

## Decisions

1. **Target version: `v1.3.0` for all 5 modules, in one pull request.** Reason: it is the first tag that has both the one-load-per-file fix (otelc PR #1483) and the line-directive fix (otelc PR #1499). The nested modules replace `github.com/DataDog/dd-iast-go` with the local tree, so all modules must use the same otelc version (see the comment in `.github/dependabot.yml:8-12`).
2. **Raise the minimum otelc version in the 4 rule files from `v1.2.1-0` to `v1.3.0`.** Reason: the tags `v1.2.1` and `v1.2.2` satisfy `>= v1.2.1-0`, but they do not have the one-load-per-file fix. With `v1.2.2`, an application that imports the root package and a sub-package gets a build failure from duplicate rule loading, not a clear message. With `v1.3.0` as the minimum, otelc stops with `requires otelc >= v1.3.0`. Builds of otelc from a pseudo-version skip this check (`CheckVersion` in `tool/internal/rule/file.go` of otelc returns no error for a pseudo-version), so builds from the otelc main branch continue to work.
3. **Remove the PKCS#12 tripwire (`knownOtelcPKCS12Gap`) and its `gap` fields.** Reason: with `v1.3.0`, otelc reports the original path and line, and the test fails with `known gap closed` until the constant is removed. The test comment (`_integration/otelc/internal/suite/cipher.go:115-132`) tells to do this. After the removal, otelc and Orchestrion must give the same location.
4. **Do not use `otelc pin`.** Reason: `otelc pin` discovers instrumentations from the remote manifest of `open-telemetry/opentelemetry-go-compile-contrib` and rewrites the tool file. The tool files of this repository are written by hand with rules that `pin` does not know: the root tool file must import only the "core" rule packages (`otel.instrumentation.go:13-16`), and the setups must import only a part of dd-iast-go. All 5 modules already have a tool file, so otelc `v1.3.0` does not use the manifest discovery (it uses it only when no tool file exists).
5. **Do not add a dependency on `opentelemetry-go-compile-contrib`.** Reason: no code, rule or tool file of this repository refers to `pkg/runtime`, `pkg/otelcconv`, `pkg/netutil` or a community instrumentation (`rg -n 'otelc/pkg|otelc-contrib|otelcconv|netutil'` finds nothing). The runtime goroutine-local storage of otelc is now inside otelc (otelc PR #1747), and otelc PR #1908 fixes its interaction with the dd-trace-go rules that also target `runtime`.
6. **Keep the `otelc.runtime.go` clean-up in `scripts/otelc-test.sh` (lines 118-136).** Reason: it is harmless, and to remove it we must first prove that otelc `v1.3.0` never leaves the file. That proof is not in scope.
7. **Add a `LICENSE-3rdparty.csv` row for `github.com/pmezard/go-difflib`.** Reason: otelc `v1.3.0` adds it as a direct dependency (`require github.com/pmezard/go-difflib v1.0.0` in its `go.mod`), and the CSV lists the tool dependencies (for example `github.com/urfave/cli/v3`). The CI check "Validate LICENSE-3rdparty.csv" generates a CSV and uploads it as an artifact. If the generated row is different, use the generated row.

## Constraints

- Change only versions, rule-file minimum versions, comments, docs, the license file and the tripwire test. Do not change rule semantics or production Go code.
- All 5 modules must have the same otelc version: `.`, `_integration/otelc`, `_integration/otelc/setups/hashonly`, `_integration/otelc/setups/rootandhash`, `benchmarks/overhead`.
- Each `go.mod` and `go.sum` must be the output of `go get go.opentelemetry.io/otelc@v1.3.0` and `go mod tidy`. Do not edit them by hand.
- Do not change the tool files (`otel.instrumentation.go` in the 5 modules), except comments.
- Do not commit `.otelc-build/` or `otelc.runtime.go` (both are in `.gitignore`).
- The pull request text and commits must not contain internal tracker keys.

## Changes

<details>
<summary>Files to change (with the current line numbers on <code>main</code> at <code>caf48b7</code>)</summary>

| Area | File | Change |
| --- | --- | --- |
| Versions | `go.mod:115`, `_integration/otelc/go.mod:108`, `_integration/otelc/setups/hashonly/go.mod:72`, `_integration/otelc/setups/rootandhash/go.mod:108`, `benchmarks/overhead/go.mod:117`, and each `go.sum` | `go get go.opentelemetry.io/otelc@v1.3.0 && go mod tidy`. Expected side upgrades: `bmatcuk/doublestar/v4` v4.10.3, `urfave/cli/v3` v3.14.0, `golang.org/x/mod` v0.42.0, `golang.org/x/sync` v0.24.0, `golang.org/x/tools` v0.52.0, new indirect `pmezard/go-difflib`. |
| Rule minimum | `iast/crypto/cipher/otelc.yml:16-23`, `iast/crypto/hash/otelc.yml:14-20`, `instrumentation/spans/otelc.yml:12-17`, `internal/build/otelc.yml:14-18` | `version: v1.3.0`. Update the comment: the minimum is the first tag with otelc PR #1483 (and PR #1499); remove "no tagged otelc release" and "main branch" text. |
| Tool file comment | `otel.instrumentation.go:18` | "needs otelc >= v1.3.0". |
| Tripwire | `_integration/otelc/internal/suite/cipher.go:115-132`, `:193-195`, `:197-198`, `:248`, `:252-253`, `:260-272` | Delete `knownOtelcPKCS12Gap`, the `cipherGap` and `gap` fields and the two `if knownOtelcPKCS12Gap ...` blocks. Expect `path` and `want.line` for both tools. |
| Docs | `README.md:14-18`, `_integration/otelc/doc.go:19-23` | README: "otelc support requires otelc `v1.3.0` or later." Remove the pseudo-version note. `doc.go`: remove the "Known difference (temporary)" paragraph. |
| License | `LICENSE-3rdparty.csv` | Add `"github.com/pmezard/go-difflib","https://github.com/pmezard/go-difflib","['BSD-3-Clause']","['Patrick Mezard']"` in sorted order, or the row that the CI check generates. |
| Not changed | `scripts/otelc-test.sh`, `.github/workflows/ci.yml`, `.github/dependabot.yml`, `.ddla-overrides`, tool files | No change is necessary (see Decisions 4 to 6). The CI already runs both tools. |

</details>

## Acceptance criteria

Each criterion has a tag that tells how it is checked:
- `[ci]`: a GitHub Actions check on the pull request head must pass.
- `[local]`: the Implementer runs the command and pastes the result in the pull request description.
- `[review]`: the Reviewer checks the diff.

1. `[review]` `rg -n '4ffef19ce088|v1\.2\.1-0' --glob '!*.sum'` prints nothing, and each of the 5 `go.mod` files has `go.opentelemetry.io/otelc v1.3.0`.
2. `[review]` The 4 rule files have `version: v1.3.0`, and their comments do not tell to use a pseudo-version.
3. `[local]` `[ci]` Two-import duplicate-rule-loading check: in `_integration/otelc/setups/rootandhash` (its tool file imports the root package and `iast/crypto/hash`), `go tool otelc go test -shuffle=on ./...` builds and passes. CI job: "Integration Tests (_integration/otelc/setups/rootandhash, otelc)".
4. `[local]` `[ci]` PKCS#12 report locations: `knownOtelcPKCS12Gap` does not exist, and `TestSuite/PKCS12` passes with otelc and with Orchestrion with the same expected path and line. CI jobs: "Integration Tests (_integration/otelc, otelc)", "Integration Tests (_integration/otelc, orchestrion)" and the `rootandhash` job.
5. `[ci]` otelc checks pass: the `test` job with `tool: otelc` (`scripts/otelc-test.sh -shuffle=on` and the package-argument rejection step), the 4 otelc integration jobs, the `Build and run cmd/app` step, and "Benchmarks (otelc)".
6. `[ci]` Orchestrion checks pass: the `test` job with `tool: orchestrion`, "Integration Tests (_integration/otelc, orchestrion)" with `Build and run cmd/app`, and "Benchmarks (orchestrion)".
7. `[ci]` "Validate LICENSE-3rdparty.csv", "Linter & Formatting", the `golangci-lint` jobs and "Code Coverage Report" pass.
8. `[review]` No tool file is changed (except comments), no file under `.otelc-build/` and no `otelc.runtime.go` is committed.

## Verification commands

<details>
<summary>Commands for the <code>[local]</code> criteria (about 5 minutes with a warm module cache)</summary>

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
```

</details>

## Local evidence

<details>
<summary>Results of a probe on a copy of <code>main</code> (<code>caf48b7</code>), with Go 1.27.4 on darwin/arm64</summary>

- After `go get go.opentelemetry.io/otelc@v1.3.0 && go mod tidy` in the 5 modules, with no other change:
  - `scripts/otelc-test.sh -count=1`: `iast/crypto/cipher`, `iast/crypto/hash` and `internal/build` pass.
  - `setups/hashonly`: passes.
  - `setups/rootandhash`: builds (no duplicate rule loading), and fails only in `TestSuite/PKCS12` with `known gap closed: otelc reports the original location of PBEWithSHAAnd40BitRC2CBC; delete knownOtelcPKCS12Gap` (also for `PBEWithSHAAnd3KeyTripleDESCBC`).
- With `knownOtelcPKCS12Gap = false` and `version: v1.3.0` in the 4 rule files:
  - `setups/rootandhash` with otelc: passes.
  - `_integration/otelc` with otelc and with Orchestrion: passes.
  - `cmd/app` built with otelc: exits 0, with `tracer_started=true gls=true`.
  - `scripts/otelc-test.sh`: passes.
- otelc did not change the committed tool files and did not leave an `otelc.runtime.go` file.

Upstream facts (from a clone of `open-telemetry/opentelemetry-go-compile-instrumentation`):
- PR #1483 (commit `87fa401`) is in `4ffef19ce088` and in `v1.3.0`.
- PR #1499 (commit `c152005`) is **not** in `4ffef19ce088`; it is in `v1.3.0`. The current pseudo-version therefore still has the PKCS#12 location gap. The bump closes it.
- Rule files with a single YAML document (a requirement since otelc PR #1887) and `inject_code` raw rules with `where.func` (a requirement since otelc PR #1880): all 4 rule files of this repository already comply. The dd-trace-go `v2.12.0` rule files use one document after a `---` marker, which otelc accepts.

</details>

## Review requirements

- The Reviewer checks each `[review]` criterion and that each `[ci]` check is green on the pull request head commit.
- The Reviewer checks that the `go.mod` and `go.sum` diffs contain only the changes from `go get` and `go mod tidy` (compare with the list in "Changes").
- The Reviewer checks that the PKCS#12 test now expects the same path and line for both tools, with no tool-specific branch.
- No adversarial review is necessary: the change is a dependency bump with an existing test suite that covers both tools.

## Risks

- **Open pull requests touch the same files.** `DataDog/dd-iast-go#93` and `DataDog/dd-iast-go#100` change `.github/workflows/ci.yml`, `.github/dependabot.yml` and `_integration/otelc/internal/suite/*.go`. Mitigation: this pull request does not change the CI files; the pull request that merges second updates its branch.
- **CI uses Go `oldstable` (1.26), the probe used Go 1.27.4.** otelc `v1.3.0` requires Go 1.26.0, so it is compatible. Mitigation: criteria 5 and 6 run on the CI Go version.
- **The license row can be wrong.** Mitigation: criterion 7; use the CSV that the check generates.

## Out of scope

- Build-system compatibility (tracked separately in Jira `APPSEC-70850`).
- Use of `otelc pin` or of `opentelemetry-go-compile-contrib` instrumentations.
- Removal of the `otelc.runtime.go` clean-up in `scripts/otelc-test.sh`.
- The otelc system-test weblog.
