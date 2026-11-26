#!/usr/bin/env bash
# Build (and optionally sign) the privacyFox verifier extension.
#
# Unsigned output is useful for development only: release Firefox refuses
# unsigned XPIs, and privacyFox refuses them too unless verification is
# disabled.
#
# Signing uses addons.mozilla.org.  Create an API key at
# https://addons.mozilla.org/developers/addon/api/key/ and export:
#
#   export AMO_JWT_ISSUER="user:12345678:123"
#   export AMO_JWT_SECRET="..."
#
# Then run:
#
#   scripts/build-verifier.sh --sign
#
# The signed archive and its SHA-256 sidecar are written to dist/.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE_DIR="$ROOT/verifier/extension"
DIST_DIR="$ROOT/dist"
UNSIGNED="$DIST_DIR/verifier-unsigned.xpi"
SIGNED_DIR="$DIST_DIR/signed"

SIGN=0
INSTALL=0
for argument in "$@"; do
  case "$argument" in
    --sign) SIGN=1 ;;
    --install) INSTALL=1 ;;
    -h|--help)
      sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "unknown argument: $argument" >&2
      exit 2
      ;;
  esac
done

command -v zip >/dev/null || { echo "zip is required" >&2; exit 1; }
mkdir -p "$DIST_DIR"

echo "==> Building unsigned archive"
rm -f "$UNSIGNED"
(
  cd "$SOURCE_DIR"
  zip -q -X -r "$UNSIGNED" manifest.json background.js
)

FINAL="$DIST_DIR/verifier.xpi"

if [[ "$SIGN" -eq 1 ]]; then
  : "${AMO_JWT_ISSUER:?set AMO_JWT_ISSUER}"
  : "${AMO_JWT_SECRET:?set AMO_JWT_SECRET}"
  command -v web-ext >/dev/null || {
    echo "web-ext is required for signing: npm install -g web-ext" >&2
    exit 1
  }
  echo "==> Signing with addons.mozilla.org (unlisted channel)"
  rm -rf "$SIGNED_DIR"
  mkdir -p "$SIGNED_DIR"
  web-ext sign \
    --source-dir "$SOURCE_DIR" \
    --artifacts-dir "$SIGNED_DIR" \
    --channel unlisted \
    --api-key "$AMO_JWT_ISSUER" \
    --api-secret "$AMO_JWT_SECRET"
  signed_file="$(find "$SIGNED_DIR" -maxdepth 1 -name '*.xpi' -print -quit)"
  if [[ -z "$signed_file" ]]; then
    echo "web-ext did not produce an XPI" >&2
    exit 1
  fi
  cp "$signed_file" "$FINAL"
else
  echo "==> WARNING: producing an unsigned archive (development only)"
  cp "$UNSIGNED" "$FINAL"
fi

(
  cd "$DIST_DIR"
  sha256sum "$(basename "$FINAL")" > "$(basename "$FINAL").sha256"
)

echo "==> Wrote $FINAL"
echo "==> Digest: $(cut -d' ' -f1 "$FINAL.sha256")"

if [[ "$INSTALL" -eq 1 ]]; then
  target="/usr/share/privacyfox/xpi"
  echo "==> Installing to $target"
  sudo install -d -m 0755 "$target"
  sudo install -m 0644 "$FINAL" "$target/verifier.xpi"
  sudo install -m 0644 "$FINAL.sha256" "$target/verifier.xpi.sha256"
  echo "==> Installed"
fi
