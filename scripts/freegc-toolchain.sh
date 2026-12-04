#!/usr/bin/env bash
# Unless explicitly stated otherwise all files in this repository are licensed
# under the Apache License Version 2.0.
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026-present Datadog, Inc.

set -euo pipefail

if [[ $# != 1 ]]; then
  echo "usage: $0 <directory>" >&2
  exit 2
fi
mkdir -p "$1"
base=$(cd "$1" && pwd -P)
root="$base/go"
if [[ -e "$root" ]]; then
  echo "toolchain destination already exists: $root" >&2
  exit 1
fi
cp -R "$(go env GOROOT)" "$root"
chmod -R u+w "$root"
probe=$(mktemp -d "$base/freegc-check.XXXXXX")
trap 'rm -rf "$probe"' EXIT
GOTOOLCHAIN=local GOROOT="$root" GOEXPERIMENT=runtimefreegc "$root/bin/go" build -o "$probe/go" cmd/go
GOTOOLCHAIN=local GOROOT="$root" GOEXPERIMENT=runtimefreegc "$root/bin/go" install cmd/compile
cp "$probe/go" "$root/bin/go"
printf '%s\n' 'package main' '//go:noinline' 'func appendGrow(n int) int { var s []byte; for i := 0; i < n; i++ { s = append(s, byte(i)) }; return len(s) }' 'func main() { _ = appendGrow(4096) }' > "$probe/main.go"
if ! GOTOOLCHAIN=local GOROOT="$root" GOEXPERIMENT=runtimefreegc "$root/bin/go" build -gcflags=-S -o "$probe/check" "$probe/main.go" > "$probe/build.log" 2>&1; then
  cat "$probe/build.log" >&2
  exit 1
fi
if ! grep -q 'runtime.growsliceNoAlias' "$probe/build.log"; then
  echo "the compiler does not emit growsliceNoAlias" >&2
  exit 1
fi
printf '%s\n' "$root"
