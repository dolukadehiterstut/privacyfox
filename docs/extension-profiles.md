# Extension profiles

An extension profile is a YAML file that tells privacyFox which VPN extension
to install, how to verify it, and which network endpoints the sandbox may reach.
Profiles are data, not code. A bad profile is rejected before the session starts.

## Where profiles are loaded from

Profile discovery is handled by `ProfileCatalog`/`Settings` (`src/privacyfox/config.py`).
Typical locations:

- packaged data: `/usr/share/privacyfox/extensions`
- system config: `/etc/privacyfox/extensions`
- user config: `~/.config/privacyfox/extensions`
- extra dirs: `PRIVACYFOX_PROFILE_DIR` (colon-separated)

Use `privacyfox list` to see discovered profiles and `privacyfox doctor` to validate them.

## Step-by-step: write a profile

### 1. Pick a compatible extension

The extension must be:

- **No account required**. privacyFox does not store credentials.
- **Auto-connect**. The kill switch is closed before Firefox can be clicked.
- **Signed**. Release Firefox rejects unsigned extensions.
- **Inspectable**. Prefer a stable AMO listing and documented behavior.

If an extension needs login, manual connect, random local proxy ports, or broad content-script behavior, it is a poor fit.

### 2. Download and pin the XPI

Download the exact XPI you intend to ship/use. Compute its SHA-256:

```sh
sha256sum my-vpn.xpi
```

Inspect metadata and confirm add-on ID:

```sh
python - <<'PY'
from pathlib import Path
from privacyfox.extensions.loader import inspect_xpi, describe
print(describe(inspect_xpi(Path("my-vpn.xpi"))))
PY
```

Record:

- `addon_id` (from manifest `browser_specific_settings.gecko.id`)
- `xpi_sha256` (64-char hex digest)
- signed status

Re-pinning is deliberate. If the vendor publishes a new XPI, the digest changes and startup should fail closed until you review and update the profile.

### 3. Discover endpoints

The allowlist must include **both** control/bootstrap endpoints and proxy/data endpoints. Missing proxy endpoints causes connect-then-fail behavior; missing control endpoints can prevent startup.

Safe discovery workflow (use a disposable VM/profile):

1. Install the extension in a normal Firefox profile.
2. Open DevTools -> Network. Enable persistent logs.
3. Start/connect the extension and load a few test pages.
4. Record domains/IPs/ports the extension uses for control and tunneling.
5. Resolve domains to IPv4 addresses and verify ownership/provider documentation where possible.
6. Repeat across time/regions if the extension rotates endpoints.

Commands that help:

```sh
# Resolve candidate hosts
getent ahostsv4 api.example.invalid

# Inspect XPI contents
unzip -p my-vpn.xpi manifest.json | jq .
```

Capture only what the extension needs. Do not add broad wildcard-like assumptions; every endpoint widens the allowlist.

### 4. Decide IP pinning

Each endpoint has:

| Key | Meaning |
| --- | --- |
| `host` | Hostname or IPv4 literal |
| `ips` | Pinned IPv4 addresses; strongly recommended |
| `ports` | Allowed TCP ports; defaults to `80,443,8080,8443` when omitted/profile default applies |

Pin `ips` whenever possible. If `ips` is empty, privacyFox may resolve before lockdown, but it accepts answers only when they are already present in the profile-wide pinned allowlist. A profile with no pinned IPv4 addresses cannot bootstrap an allowlist from DNS and fails closed.

CDN rotation: if a provider rotates IPs, startup may fail closed. Review the new IPs, confirm they belong to the provider, update YAML deliberately, and re-test.

### 5. Write YAML

Create `~/.config/privacyfox/extensions/my-vpn.yaml`:

```yaml
slug: my-vpn
name: My VPN
addon_id: addon@example.com
description: Free, no-account browser VPN extension.
homepage: https://example.com/
xpi: /usr/share/privacyfox/xpi/my-vpn.xpi
xpi_sha256: "<64 hex sha256>"
requires_account: false
auto_start: true
endpoints:
  # Control/bootstrap
  - host: api.example.com
    ips: [203.0.113.10]
    ports: [443]

  # Proxy/data
  - host: proxy-1.example.net
    ips: [198.51.100.20]
    ports: [443, 8443]

preferences: {}
managed_storage: null
notes: "Document how endpoints were discovered and when they were last reviewed."
```

`xpi` may be absolute or relative to the profile file. For packaged installs, prefer absolute paths under `/usr/share/privacyfox/xpi/`.

### 6. Validate

```sh
privacyfox list
privacyfox doctor
```

Fix any schema, digest, signature, or endpoint errors before testing.

### 7. Run leak tests

Start the profile and run the manual checks in [`docs/leak-testing.md`](leak-testing.md). A profile that fails IP/DNS/IPv6/WebRTC/direct-egress checks must not be used.

## Schema reference

| Key | Type | Meaning |
| --- | --- | --- |
| `slug` | string | Stable ID, lowercase, used by CLI |
| `name` | string | Human-readable label |
| `addon_id` | string | AMO/manifest gecko id |
| `xpi` | string | Path to XPI (absolute or relative to YAML) |
| `xpi_sha256` | string | SHA-256 of the XPI |
| `requires_account` | bool | Must be `false` |
| `auto_start` | bool | Must be `true` |
| `endpoints` | list | Allowed control/proxy hosts |
| `preferences` | mapping | Optional Firefox prefs; cannot weaken locked prefs |
| `managed_storage` | mapping/null | Optional `browser.storage.managed` values |
| `notes` | string | Free-form operator notes |

## Validation rules

privacyFox rejects:

- missing/invalid required fields
- `requires_account: true`
- `auto_start: false`
- IPv6 endpoints or addresses
- bad/missing SHA-256
- XPI add-on ID mismatch
- unsigned XPI (where signature required)
- attempts to override locked security preferences
- unpinned DNS answers outside the profile allowlist

## Managed storage

Some extensions read `chrome.storage.managed` for auto-connect. Example:

```yaml
managed_storage:
  autoConnect: true
  selectedLocation: nl
```

Only use keys the extension documents. privacyFox does not interpret them.

## Security notes

- `endpoints` are the network trust boundary. Keep them minimal.
- Pin IPs and XPI digests. Do not accept silent updates.
- Re-run leak tests after extension updates, endpoint changes, or Firefox upgrades.
- A pinned malicious extension is still malicious; pinning protects integrity, not intent.
