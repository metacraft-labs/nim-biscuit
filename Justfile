# nim-biscuit: Biscuit tokens for Nim. Run `just` for the recipe list.
#
# Every recipe runs inside the dev shell (`nix develop`, or direnv with the
# committed `.envrc`), which provides nim, nph, OpenSSL, shellcheck, nixfmt,
# actionlint and the two pinned Nim dependencies (config.nims finds them).

set shell := ["bash", "-euo", "pipefail", "-c"]

runner := "build/bin/biscuit-samples"

default:
    @just --list

# Build the sample runner into build/bin/.
build:
    mkdir -p build/bin
    nim c -d:release --hints:off -o:{{ runner }} tools/sample_runner.nim

# The complete suite: every upstream sample, then the unit and property
# tests (tests/test_*.nim). About a minute, most of it compiling.
test: test-samples test-unit

alias t := test

# Every upstream format-version-3 sample (upstream/biscuit/samples/v3): the
# token, the authorizer code and the expected result, world and revocation
# identifiers, with a line per validation and a JSON report in
# build/samples-report.json. Fails unless the number of samples run equals
# the number the manifest lists.
test-samples: build
    {{ runner }} --samples upstream/biscuit/samples/v3 --report build/samples-report.json

# The unit and property tests. `just test-unit attenuation` runs one file.
test-unit only="":
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p build/tests
    failed=()
    for t in tests/test_*.nim; do
      name="$(basename "$t" .nim)"
      if [ -n "{{ only }}" ] && [ "$name" != "test_{{ only }}" ]; then continue; fi
      echo "=== $name"
      if ! nim c --hints:off -o:"build/tests/$name" "$t" || ! "build/tests/$name"; then
        failed+=("$name")
      fi
    done
    if [ "${#failed[@]}" -gt 0 ]; then
      echo "FAILED: ${failed[*]}" >&2
      exit 1
    fi
    echo "all unit tests passed"

# The recorded mutations (scripts/mutations.sh): each is applied to a copy
# of the tree and must turn its test red. Several minutes.
test-mutants:
    bash scripts/mutations.sh

# All linters and checks.
lint: lint-nim lint-shell lint-nix lint-ci check-public-boundary

# Formatting is nph's, and every module type-checks with no unused import.
lint-nim:
    nph --check src tests tools
    for f in src/biscuit.nim tools/sample_runner.nim tests/test_*.nim; do \
      nim check --hints:off --warningAsError:UnusedImport:on "$f"; \
    done

lint-shell:
    shellcheck scripts/*.sh

lint-nix:
    nixfmt --check flake.nix

lint-ci:
    actionlint .github/workflows/*.yml

# This repository is public: nothing in it names a private repository,
# plan or document.
check-public-boundary:
    bash scripts/check_public_boundary.sh

# Auto-format all source files.
format: format-nim format-nix

alias fmt := format

format-nim:
    nph src tests tools

format-nix:
    nixfmt flake.nix

# Set the package version: `just bump-version 0.2.0`. biscuit.nimble is the
# one place it is stated; the flake reads it from there. A release is the
# tag `v<version>` on the commit that carries it.
bump-version new:
    #!/usr/bin/env bash
    set -euo pipefail
    [[ "{{ new }}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "bump-version: expected X.Y.Z, got {{ new }}" >&2; exit 2; }
    sed -i -E 's/^version = "[^"]*"$/version = "{{ new }}"/' biscuit.nimble
    grep -n '^version = ' biscuit.nimble

# Remove build outputs and the per-checkout nimcache.
clean:
    rm -rf build .nimcache
