# Extension profiles

A profile is a YAML file that describes one browser VPN extension. It is the
only place where extension-specific knowledge lives, which keeps the
privileged code generic.

Profiles are loaded from, in order:

1. the package's `data/extensions` directory (templates only),
2. `$XDG_CONFIG_HOME/privacyfox/extensions` (default
   `~/.config/privacyfox/extensions`),
3. `/etc/privacyfox/extensions`,
4. `/usr/share/privacyfox/extensions`.

`PRIVACYFOX_PROFILE_DIR` prepends additional directories (colon-separated).
When two profiles share a slug, the later directory wins.

## Schema

```yaml
slug: my-vpn
name: My VPN
addon_id: my-vpn@example.invalid
description: A free, no-account, auto-connect extension.
homepage: https://example.invalid/
xpi: my-vpn.xpi
xpi_sha256: "<64 hex characters>"
requires_account: false
auto_start: true
endpoints:
  - host: api.example.invalid
    ips: [203.0.113.10]
    ports: [443]
  - host: proxy.example.invalid
    ips: [203.0.113.11, 203.0.113.12]
    ports: [443, 8080]
preferences:
  network.proxy.type: 1
managed_storage:
  autoConnect: true
notes: Free text shown in the GUI tooltip.
```

### Required fields

| Field | Type | Meaning |
| --- | --- | --- |
| `slug` | string | Lowercase letters, digits and `-`; unique identifier |
| `name` | string | Display name |
| `addon_id` | string | Must match the id inside the XPI manifest |
| `xpi` | path | Signed XPI; relative paths resolve against the YAML file |
| `xpi_sha256` | string | Pinned SHA-256 of the XPI |
| `endpoints` | list | At least one host the extension contacts |

### Optional fields

| Field | Default | Meaning |
| --- | --- | --- |
| `description` | empty | Shown in the profile list |
| `homepage` | empty | Shown in the tooltip |
| `notes` | empty | Shown in the tooltip |
| `preferences` | empty | Extra Firefox preferences |
| `managed_storage` | none | `3rdparty` managed storage object |

### Rejected values

- `requires_account: true` — privacyFox never stores credentials, and the
  profile is ephemeral.
- `auto_start: false` — the sandbox cannot click a connect button, and the
  kill switch is already closed.
- IPv6 addresses anywhere.
- A missing or malformed `xpi_sha256`.
- A preference that tries to change a locked hardening value.

## Endpoints

`endpoints` is the allowlist. It must contain **both**:

- the control/bootstrap endpoints the extension uses to discover and configure
  its proxy, and
- the proxy data endpoints that carry browser traffic.

Allowing only the bootstrap produces an extension that connects and then
cannot proxy anything. The session will fail verification, which is the
correct outcome, but it is confusing to debug.

Each endpoint:

| Key | Meaning |
| --- | --- |
| `host` | Hostname or IPv4 literal |
| `ips` | Pinned IPv4 addresses; strongly recommended |
| `ports` | Optional ports; defaults to `80, 443, 8080, 8443` |

Pinning `ips` makes startup deterministic and independent of the host
resolver. If some endpoint leaves `ips` empty, the host resolver may run before
lockdown, but every returned IPv4 address must already be pinned on another
endpoint in the same profile. A profile with no pinned IPv4 addresses cannot
bootstrap an allowlist from DNS and fails closed. CDN rotations therefore need
a reviewed profile update instead of being accepted automatically.

`/etc/hosts` inside the sandbox maps each hostname to the first pinned
address. A hostname with several addresses is allowed in nftables but only the
first is used for name resolution; list the primary address first.

## Pinning an XPI

1. Download the signed XPI from the vendor or from addons.mozilla.org.
2. Verify that it is signed and that the add-on id matches:

   ```sh
   python - <<'PY'
   from pathlib import Path
   from privacyfox.extensions.loader import inspect_xpi, describe
   print(describe(inspect_xpi(Path("my-vpn.xpi"))))
   PY
   ```

3. Compute the digest:

   ```sh
   sha256sum my-vpn.xpi
   ```

4. Put the digest in `xpi_sha256`. The helper refuses to start if the file on
   disk does not match.

Re-pinning is a deliberate act. When the vendor publishes a new version, the
profile will fail closed until you review the new archive and update the
digest. This is the intended trade-off: no silent extension updates.

## Managed storage

Some extensions read `chrome.storage.managed` to enable auto-connect without
an account. The `managed_storage` mapping is delivered through Firefox's
`3rdparty` policy, keyed by `addon_id`:

```yaml
managed_storage:
  autoConnect: true
  selectedLocation: nl
```

Only use keys the extension documents. privacyFox does not interpret them.

## Preferences

`preferences` are merged into `user.js` after the hardening set. A profile may
add compatibility preferences, but it may not override the locked ones. The
locked set includes RFP, letterboxing, WebRTC, disk cache, history, telemetry,
DoH and extension updates.

A profile that tries to weaken a locked preference is rejected at load time
with a `ConfigError`.

## Example: adding a profile

```sh
mkdir -p ~/.config/privacyfox/extensions
cp /usr/share/privacyfox/extensions/example.yaml.template \
   ~/.config/privacyfox/extensions/my-vpn.yaml
# edit slug, name, addon_id, xpi, xpi_sha256 and endpoints
privacyfox list
privacyfox doctor
privacyfox start my-vpn
```

## Choosing an extension

The project does not bundle a VPN extension. When evaluating one, prefer:

- no account and no email requirement,
- automatic connect on startup,
- a documented, stable set of proxy endpoints,
- a signed AMO listing,
- no broad host permissions beyond what proxying needs,
- no content scripts that inject into every page.

Avoid extensions that require a login, that randomise their own timezone or
user agent, or that cannot auto-connect. Those either cannot work in an
ephemeral profile or add fingerprinting surface that privacyFox cannot
control.
