#!/usr/bin/env bash
# The recorded mutations. Each one changes one decision in a copy of this
# tree and must turn the test named beside it red; a mutation that leaves
# its test green means the test does not test what it claims. The tree
# itself is never modified.
#
# Usage: bash scripts/mutations.sh [name]   (inside the dev shell)
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# name | file | text to replace | replacement | test (a tests/ file stem, or "samples")
mutations=(
  "attenuation-proof|src/biscuit/token.nim|    if not matches:|    if false:|test_attenuation"
  "attenuation-block-signature|src/biscuit/token.nim|    verifyWith(current, payload, b.signature, i, \"the block signature\")|    if i == 0: verifyWith(current, payload, b.signature, i, \"the block signature\")|test_attenuation"
  "check-result|src/biscuit/authorizer.nim|  matched != (check.kind == ckReject)|  true|samples"
  "origin-trust|src/biscuit/datalog.nim|    if trusted.binarySearch(id) < 0:|    if false:|test_datalog"
  "integer-overflow|src/biscuit/datalog.nim|  if (b > 0 and a > high(int64) - b) or (b < 0 and a < low(int64) - b):|  if false:|test_datalog"
  "fact-limit|src/biscuit/datalog.nim|        if world[].count + fresh.len >= limits.maxFacts:|        if false:|test_datalog"
  "duplicate-field|src/biscuit/protobuf.nim|  if field in s.seen:|  if false:|test_protobuf"
  "string-escape|src/biscuit/printer.nim|      result.add \"\\\\\\\"\"|      result.add \"\\\"\"|test_printer_parser"
  "small-order|src/biscuit/crypto.nim|    if hasSmallOrder(key.bytes) or hasSmallOrder(signature[0 ..< 32]):|    if false:|test_crypto"
  "block-checks-skipped|src/biscuit/authorizer.nim|    for i in 1 ..< t.blockCount:|    for i in 1 ..< 1:|test_attenuation"
  "signature-downgrade|src/biscuit/token.nim|    if b.version < highestVersion:|    if false:|test_token"
  "expression-deadline|src/biscuit/datalog.nim|    if (i and 63) == 63:|    if false:|test_datalog"
  "external-signature-unchecked|src/biscuit/token.nim|    if b.externalSignature.isSome:|    if false:|test_token"
  "previous-scope|src/biscuit/datalog.nim|        for i in 0 .. currentBlock:|        for i in 0 .. currentBlock + 1:|test_datalog"
  "invalid-rule-block|src/biscuit/authorizer.nim|        result.invalidRuleBlock = i|        result.invalidRuleBlock = 0|samples"
)

copy_tree() {
  rm -rf "$work/tree"
  mkdir -p "$work/tree"
  (cd "$root" && tar cf - config.nims src tests tools upstream) | (cd "$work/tree" && tar xf -)
}

run_test() {
  local test="$1"
  (
    cd "$work/tree"
    mkdir -p build
    if [ "$test" = samples ]; then
      nim c --hints:off -o:build/runner tools/sample_runner.nim >/dev/null 2>&1 &&
        build/runner --samples upstream/biscuit/samples/v3 >build/out.txt 2>&1
    else
      nim c --hints:off -o:build/t "tests/$test.nim" >/dev/null 2>&1 &&
        build/t >build/out.txt 2>&1
    fi
  )
}

failed=()
for m in "${mutations[@]}"; do
  IFS='|' read -r name file from to test <<<"$m"
  if [ $# -gt 0 ] && [ "$1" != "$name" ]; then continue; fi
  copy_tree
  content="$(<"$work/tree/$file")"
  if [[ "$content" != *"$from"* ]]; then
    echo "MUTATION $name: the text to replace is no longer in $file" >&2
    failed+=("$name")
    continue
  fi
  printf '%s\n' "${content/"$from"/"$to"}" >"$work/tree/$file"
  if run_test "$test"; then
    echo "SURVIVED $name: $test stayed green"
    failed+=("$name")
  else
    echo "KILLED   $name: $test went red"
  fi
done

if [ "${#failed[@]}" -gt 0 ]; then
  echo "mutations not killed: ${failed[*]}" >&2
  exit 1
fi
echo "every recorded mutation turned its test red"
