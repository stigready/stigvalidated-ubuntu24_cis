#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fails if any commit in the range names a forbidden identity in its author, committer, message or trailers.
#   tools/check-commit-identities.sh [<base>..<head>]     (default: every commit reachable from HEAD)
set -euo pipefail
range="${1:-HEAD}"
bad="$(git log --format='%x01%H%x09%an <%ae>%x09%cn <%ce>%x09%B' "$range" | tr '\n\001' ' \n' \
       | grep -iE 'l[y]nk|e[l]veo' | cut -f1 | tr -d ' ' || true)"
if [ -n "$bad" ]; then
  echo "FAIL: commit(s) name a forbidden identity:"; echo "$bad"; exit 1
fi
echo "ok: $(git rev-list --count "$range") commit(s) checked"
