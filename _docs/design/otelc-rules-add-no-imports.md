## Decisions

| Decision | Choice | Reason |
|---|---|---|
| Long-term `otelc` fix | Leave [ADR 0009](https://github.com/open-telemetry/opentelemetry-go-compile-instrumentation/pull/1869) to its current owner. Do not open a competing `otelc` PR. | The Go team considers separate builds unsound for test variants, PGO and compiler flags. Upstream accepted the overlay approach and closed a duplicate attempt. An alternative would need an ADR and maintainer agreement. |
| Immediate change | Change the eight IAST crypto declaration files in `DataDog/dd-iast-go` so they add no imports to their targets. | The current rules add `context` only to pass `nil`. Removing that import works with the pinned `otelc` and meets ADR 0009 rule 2, including when GOROOT is in the module cache. |
| Reporting calls | Add unexported push-linkname reporting functions without a context parameter. Each calls `vulnerability.Report` directly and shares skip-frame construction with the existing public function. | The signatures use correct types and add no reporting wrapper frame. Public APIs and Orchestrion rules stay unchanged. |
| Import guard | Test all rule files found by the module's `scripts/otelc-test.sh` discovery method, including their `add_file` sources and rule-level imports. | This detects new imports that can fail on current Go tip or violate ADR 0009 rule 2. |
| Recovery | Revert the resulting PR if needed. Do not change build environment variables or `otelc` versions. | This limits the change to IAST rules and leaves user build cache keys and `runtime.Version()` unchanged. |

### Scope and approval

This is a **partial fix**, not a complete restoration of `otelc` on Go tip. `otelc` main still fails when another rule adds an import. The Sentinel build still fails on the separate `dd-trace-go` AppSec `dyngo` rules after the IAST imports are removed. The two upstream changes remain separate work. At the approval gate, Romain must confirm whether this work is complete when the IAST PR merges or only after both upstream fixes land.

This draft contains only this document. Remove `_docs/design/otelc-rules-add-no-imports.md` before merging the implementation PR.

## Problem and evidence

Go tip separates compiler archives from tool export data. `otelc` resolves imports added by rules with `go list -export` and places the result in the compiler's `importcfg`. With the new default, the result is indexed export data rather than the compiler archive; compilation fails. See [golang/go#79427](https://github.com/golang/go/issues/79427) and [the upstream tracker](https://github.com/open-telemetry/opentelemetry-go-compile-instrumentation/issues/1740).

Tests with Go tip at [golang/go@3fabb12e](https://github.com/golang/go/commit/3fabb12ed4319bf21867d5ad5ff0032b9f21c8b1) showed:

- `otelc` main failed on a rule-added `container/list` import; the full-build `GOEXPERIMENT=nogolistexportnewformat` workaround passed. Go 1.27.4 also passed.
- The IAST Sentinel build with the pinned `otelc` failed on a rule-added `context` import. The full-build experiment workaround passed.
- Removing `context` from the eight IAST crypto declarations moved the first failure to the `dd-trace-go` `dyngo` rule. Removing the `dyngo` blank import locally as well made Sentinel pass without the experiment. That local removal is not part of this PR.
- The `dd-trace-go` tracer targets already import their rule-added packages. Its `dyngo` target does not.

```mermaid title="Rule-added import on Go 1.28: before and after"
flowchart TD
  R[Rule adds import to package P] --> Q{Does P already import it?}
  Q -- yes --> OK[Import is in the compile importcfg: build OK]
  Q -- no --> N[otelc toolexec: nested go list -export]
  N --> G{Go version}
  G -- "<= 1.27" --> A[Compiler archive: build OK]
  G -- "1.28 default" --> I[Indexed export data: compile error]
  N -. ADR 0009 step 2, upstream .-> O[Setup writes overlay; go plans the import]
  O --> M{Is P in the module cache?}
  M -- no --> OK
  M -- yes --> X[Setup error: rule must not add an import]
  subgraph This PR, dd-iast-go
    F[Crypto declarations: no new import] --> Q
  end
```

## Alternatives

- **Nested archive probes:** rejected. Separate builds do not faithfully reproduce test variants, PGO and compiler flags; `$WORK` layout is not a stable API. The upstream attempts were closed.
- **Disable the export experiment only for nested `go list`:** rejected. Compiler object headers include enabled experiments, so the compiler rejects the mismatch with the main build.
- **Use `TESTGO_EXPORT_ARCHIVE=1`:** rejected. It is a temporary Go test hook, not a supported interface.
- **Disable the experiment for the full build:** rejected. It changes `runtime.Version()` and user builds, depends on a temporary opt-out, does not cover drop-in mode and needs an upstream ADR.
- **Disable the experiment only in a Go tip CI job:** rejected. The job would no longer test the default Go tip behavior. The base branch does not yet have that job.
- **Use `any` in place of `context.Context` or add a reporting wrapper:** rejected. The former relies on interface ABI layout; the latter changes the reporting stack depth.

## Constraints and implementation

1. In `iast/crypto/cipher/cipher.go`, add `import _ "unsafe"`, a shared `weakCipherSkipFrames(buf, name, ns, cls, method)` helper and a push `//go:linkname reportWeakCipherNoContext` function with parameters `(name, ns, cls, method string)`. Apply `//nolint:unused // Called via //go:linkname from otelc_decl_*.go.` to the unexported function. Return immediately on `if !config.Enabled { return }` before building skip frames. Both it and `ReportWeakCipher` call `vulnerability.Report` directly using the helper.
2. In `iast/crypto/hash/hash.go`, use the same pattern for `reportWeakHashNoContext(hash crypto.Hash)`: import `_ "unsafe"`, use the same `nolint` explanation and push directive, check `config.Enabled` before building frames, and call `vulnerability.Report` directly. Preserve the public function and behavior.
3. Remove `context` from all eight `iast/crypto/{cipher,hash}/otelc_decl_*.go` files. Link the declarations to the new functions and remove their context parameters. Remove the corresponding `nil,` arguments in the `otelc.yml` advice. Leave `orchestrion.yml` and the public API unchanged.
4. Add an import-guard test at `iast/crypto/otelc_imports_test.go`. Discover module package directories using `go list ./...`, as in `scripts/otelc-test.sh:74`, and scan `otelc.yml`, `otelc.yaml`, `*.otelc.yml` and `*.otelc.yaml` in each. Parse rule YAML, parse each `add_file` source with `go/parser`, and inspect both its AST imports and rule-level `imports:` maps. For each target, permit only `unsafe` or imports already present in the target's `go list` imports. Fail on missing rules, `go list` failures, YAML errors and Go parse errors. The scan covers this module, not nested modules or dependency rule files. `go list` sees the host GOOS/GOARCH and default build tags; it does not prove safety for other platforms or tags. Record that limitation in the test. Promote `go.yaml.in/yaml/v3` from indirect to direct in `go.mod` with `go mod tidy`.
5. Keep support for Go 1.26.6 and later, including Go 1.27 and Go tip. Do not change `GOEXPERIMENT`, `GOFLAGS`, overlays or the pinned `otelc` version. Keep separate build caches for Orchestrion and otelc tests.

The stack depth is important: `internal/vulnerability/report.go:69,74,84,91,144` uses `skipCaptureFrames = 2` for `Report` and its vulnerability-specific caller. Both new functions call `vulnerability.Report` directly; the skip-frame helper returns before that call. Bodyless cross-package linkname calls cannot be inlined. Use push `//go:linkname` in the defining package to retain the unexported target.

## Acceptance Criteria

- [ ] `[unit]` `go test ./iast/crypto/...` passes on Go 1.27 and Go tip. Disabled IAST returns before skip-frame construction in both new functions.
- [ ] `[unit]` The guard finds all module rule file patterns and checks source and rule-level imports. On a local copy, restore `context` in each crypto declaration in turn and confirm the guard fails. Confirm `grep -n '"context"' iast/crypto/*/otelc_decl_*.go` returns no matches.
- [ ] `[lint]` `golangci-lint run ./...` and `go tool checklocks ./...` pass. Run the repository's other applicable format and lint checks.
- [ ] `[integration]` `scripts/otelc-test.sh -count=1` passes on Go 1.27, with existing weak cipher and weak hash location assertions unchanged. `go tool orchestrion go test ./iast/crypto/...` passes.
- [ ] `[integration]` Run the `_integration/otelc` tests with both tools, including `cmd/app` and the `setups/hashonly` and `setups/rootandhash` modules. The existing checks for sink calls during package initialization pass.
- [ ] `[integration]` On Go tip, the Sentinel build fails in neither a crypto nor an `x/crypto` target. If it fails, identify the first failure; the observed remaining failure is `dyngo`. With the `dyngo` blank import removed only in a local copy, build and run Sentinel and confirm `sentinel: ok`.
- [ ] `[ci]` Required PR jobs pass. The base `main` branch does not currently define `gotip (otelc)`; if a Go tip job is added, report its result separately and identify any `dyngo` failure.
- [ ] `[docs]` This document contains no private issue identifiers or private mention links and is removed before merge.

## Review requirements and risks

Romain approves this design and its partial scope before implementation. The reviewer checks the stack-frame behavior, import guard coverage, disabled-path allocations, and feature parity between the two instrumentation tools. Existing location assertions must not change merely to make tests pass.

The remaining risks are a shifted report location, platform-specific imports missed by the host-only guard, and a future Go tip change. Direct reporting calls and location assertions address the first; the guard explicitly states its platform and tag limits; the Go tip Sentinel check detects the last. ADR 0009 may change, but rules that add no imports remain compatible with its proposed restriction.

Before posting upstream, Romain approves the exact text of a comment on [the overlay proposal](https://github.com/open-telemetry/opentelemetry-go-compile-instrumentation/pull/1869): report that IAST rules comply after this change, that `dyngo` does not yet, that GOROOT may be in the module cache, and offer help with the next rollout step. If no step-two PR exists when Go 1.28rc1 is published, recommend asking upstream to take that step rather than opening a competing PR.

## Follow-up

- `dd-trace-go` owns its `dyngo` rule fix; the separate failure blocks a green full Go tip Sentinel build.
- Upstream `otelc` owns ADR 0009 and a Go tip integration check. Once the overlay implementation lands, verify `otelc` main without `GOEXPERIMENT`.
- An `otelc` binary built with Go 1.27.4 and run with a Go tip GOROOT produced an empty error in `tool/internal/ast.ParseFileFast`; the cause and origin were not established.
