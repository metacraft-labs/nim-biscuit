#!/usr/bin/env bash
# This repository is public. Nothing in it may name or link a private
# repository, a delivery plan, or a private specification: its documents are
# self-contained and cite only public standards. This check greps every file
# git would commit (tracked and untracked, ignored files excepted) for the
# spellings such references take, and fails listing each hit.
#
# The patterns: a repository with a -pm or -specs suffix (the private
# project-management repositories), a milestone identifier of the form
# ABC-M3 or ABC-D3, a plan file, and an "issues/" path. This script itself
# is excluded, since it has to spell the patterns.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

patterns=(
  -e '[A-Za-z0-9]-(pm|specs)\b'
  -e '\b[A-Z]{2,5}-(M|D|AREQ)[0-9]+\b'
  -e '\.milestones\.org'
  -e '\bissues/[0-9]{4}-'
)

hits=0
while IFS= read -r -d '' file; do
  [ "$file" = scripts/check_public_boundary.sh ] && continue
  [ -f "$file" ] || continue
  if grep -nEH "${patterns[@]}" -- "$file"; then
    hits=1
  fi
done < <(git ls-files -z --cached --others --exclude-standard)

if [ "$hits" -ne 0 ]; then
  echo "check-public-boundary: the lines above name private material; rewrite them self-contained." >&2
  exit 1
fi
echo "check-public-boundary: no private references"
