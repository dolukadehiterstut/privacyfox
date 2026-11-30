#!/usr/bin/env bash
# Run the local quality gates.  Missing optional tools are skipped with a
# warning so the script works in a minimal checkout.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-.venv/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi

echo "==> compileall"
"$PYTHON" -m compileall -q src tests

echo "==> pytest"
"$PYTHON" -m pytest -q

if "$PYTHON" -m ruff --version >/dev/null 2>&1; then
  echo "==> ruff"
  "$PYTHON" -m ruff check src tests
else
  echo "==> ruff not installed; skipping"
fi

if "$PYTHON" -m mypy --version >/dev/null 2>&1; then
  echo "==> mypy"
  "$PYTHON" -m mypy src/privacyfox
else
  echo "==> mypy not installed; skipping"
fi

if command -v nft >/dev/null 2>&1 && command -v unshare >/dev/null 2>&1; then
  echo "==> nftables ruleset check"
  bash scripts/check-nftables.sh
else
  echo "==> nftables ruleset check skipped (nft/unshare not available)"
fi
