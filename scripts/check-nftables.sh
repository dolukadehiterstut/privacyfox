#!/usr/bin/env bash
# Generate representative nftables rulesets and validate them with nft -c.
# Runs in an unprivileged network namespace when possible.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-.venv/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi

if ! command -v nft >/dev/null 2>&1; then
  echo "SKIP: nft not installed"
  exit 0
fi

if ! command -v unshare >/dev/null 2>&1; then
  echo "SKIP: unshare not installed"
  exit 0
fi

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

PYTHONPATH="$ROOT/src" "$PYTHON" - <<'PY' "$tmpdir"
from pathlib import Path
import sys

from privacyfox.core.firewall import (
    host_guard_ruleset,
    namespace_ruleset,
    nat_ruleset,
    panic_ruleset,
)
from privacyfox.models import NetworkLayout

out = Path(sys.argv[1])
layout = NetworkLayout.for_session("deadbeef", "eth0")
allowed_ips = ("203.0.113.10", "198.51.100.7")
ports = (443, 8443)
(out / "namespace.nft").write_text(namespace_ruleset(layout, allowed_ips, ports), encoding="utf-8")
(out / "guard.nft").write_text(host_guard_ruleset(layout, allowed_ips, ports), encoding="utf-8")
(out / "nat.nft").write_text(nat_ruleset(layout), encoding="utf-8")
(out / "panic.nft").write_text(panic_ruleset(layout), encoding="utf-8")
print(out)
PY

check_file() {
  local file="$1"
  if unshare -Urn nft -c -f "$file" >/dev/null 2>&1; then
    echo "OK: $(basename "$file") (unshare -Urn)"
    return 0
  fi
  if nft -c -f "$file" >/dev/null 2>&1; then
    echo "OK: $(basename "$file")"
    return 0
  fi
  if command -v sudo >/dev/null 2>&1 && sudo -n nft -c -f "$file" >/dev/null 2>&1; then
    echo "OK: $(basename "$file") (sudo)"
    return 0
  fi
  echo "FAIL: $(basename "$file")" >&2
  nft -c -f "$file" >&2 || true
  return 1
}

status=0
for file in "$tmpdir"/*.nft; do
  check_file "$file" || status=1
done

if [[ $status -ne 0 ]]; then
  echo "nftables ruleset validation failed" >&2
  exit 1
fi

echo "nftables rulesets validated"
