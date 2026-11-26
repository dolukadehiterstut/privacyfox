#!/usr/bin/env bash
# Install a development helper and Polkit action from a source checkout.
#
# This is for hacking on privacyFox without building a package.  It installs
# a small wrapper under /usr/local that runs the helper from this checkout,
# plus a Polkit action that allows the GUI to start it through pkexec.
#
#   scripts/install-dev.sh
#   export PRIVACYFOX_HELPER=/usr/local/lib/privacyfox/privacyfox-helper
#   .venv/bin/privacyfox doctor
#   .venv/bin/privacyfox
#
# Uninstall with:
#   sudo rm /usr/local/lib/privacyfox/privacyfox-helper \
#           /usr/local/share/polkit-1/actions/io.github.privacyfox.dev.policy

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"
HELPER_DIR="/usr/local/lib/privacyfox"
HELPER="$HELPER_DIR/privacyfox-helper"
POLICY="/usr/local/share/polkit-1/actions/io.github.privacyfox.dev.policy"

if [[ ! -x "$PYTHON" ]]; then
  echo "Python interpreter not found: $PYTHON" >&2
  echo "Create .venv and install the project first." >&2
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo -- "$0" "$@"
fi

echo "==> Installing helper wrapper"
install -d -m 0755 "$HELPER_DIR"
cat > "$HELPER" <<EOF
#!/bin/sh
exec env PYTHONPATH="$ROOT/src" "$PYTHON" -m privacyfox.helper.daemon "\$@"
EOF
chmod 0755 "$HELPER"

echo "==> Installing Polkit action"
install -d -m 0755 "$(dirname "$POLICY")"
cat > "$POLICY" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>privacyFox (development)</vendor>
  <action id="io.github.privacyfox.dev.helper">
    <description>Run the privacyFox development helper</description>
    <message>Authentication is required to create the privacyFox sandbox.</message>
    <defaults>
      <allow_any>no</allow_any>
      <allow_inactive>no</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">$HELPER</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>
  </action>
</policyconfig>
EOF
chmod 0644 "$POLICY"

echo "==> Creating runtime and policy directories"
install -d -m 0755 /run/netns
install -d -m 0700 /run/privacyfox
install -d -m 0755 /etc/firefox/policies
install -d -m 0755 /etc/privacyfox/extensions

echo "==> Installing the native-messaging host"
install -Dm755 "$ROOT/verifier/native-host/privacyfox-verifier-host" \
  /usr/local/lib/privacyfox/privacyfox-verifier-host

if [[ -f "$ROOT/dist/verifier.xpi" ]]; then
  echo "==> Installing dist/verifier.xpi"
  install -d -m 0755 /usr/local/share/privacyfox/xpi
  install -m 0644 "$ROOT/dist/verifier.xpi" /usr/local/share/privacyfox/xpi/verifier.xpi
  if [[ -f "$ROOT/dist/verifier.xpi.sha256" ]]; then
    install -m 0644 "$ROOT/dist/verifier.xpi.sha256" \
      /usr/local/share/privacyfox/xpi/verifier.xpi.sha256
  fi
else
  echo "==> No dist/verifier.xpi; verification will be unavailable in development"
fi

cat <<EOF

Development helper installed.

Add these to your shell (or ~/.config/environment.d/privacyfox.conf):

  export PRIVACYFOX_HELPER=$HELPER
  export PRIVACYFOX_NATIVE_HOST=/usr/local/lib/privacyfox/privacyfox-verifier-host
  export PRIVACYFOX_VERIFIER_XPI=/usr/local/share/privacyfox/xpi/verifier.xpi

If you do not have a signed verifier XPI yet, export:

  export PRIVACYFOX_REQUIRE_VERIFICATION=0

Then run:

  $ROOT/.venv/bin/privacyfox doctor
  $ROOT/.venv/bin/privacyfox
EOF
