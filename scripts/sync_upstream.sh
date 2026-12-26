#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Local helper: merge tiann/iauth main into this fork's main.
# Usage: scripts/sync_upstream.sh [--push]
set -eu

DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$DIR"

if ! git remote get-url upstream >/dev/null 2>&1; then
  git remote add upstream https://github.com/tiann/iauth.git
fi

git fetch upstream main

if git merge-base --is-ancestor upstream/main HEAD; then
  echo "Already up to date with upstream/main."
  exit 0
fi

if ! git merge --no-edit -m "chore: sync upstream tiann/iauth" upstream/main; then
  echo "Merge conflict. Resolve manually." >&2
  exit 1
fi

if [ "${1:-}" = "--push" ]; then
  git push origin main
fi
