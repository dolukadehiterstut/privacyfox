# privacyFox

privacyFox launches Firefox inside a dedicated Linux network namespace whose
egress is default-deny. The only traffic that can leave the namespace is
traffic to the VPN extension's pinned endpoints, and the browser is only
declared *protected* after a companion extension proves that its exit address
differs from the host's real address.

It is a desktop launcher for Arch Linux, written in Python 3.11+ and PyQt6.
It is not a system VPN, it does not create a TUN device, and it does not
pretend that a browser extension is equivalent to WireGuard.

```
┌──────────────────────────────────────────────────────────────┐
│ host                                                         │
│                                                              │
│  GUI (unprivileged) ──pkexec──▶ helper (root)                │
│                                   │                          │
│                                   ├─ netns pf-<id>           │
│                                   │    └─ nft: default drop │
│                                   ├─ veth pfh-/pfv-          │
│                                   ├─ host guard + masquerade │
│                                   └─ tmpfs profile (noswap)  │
│                                                              │
│  Firefox (unprivileged, inside netns)                        │
│    ├─ VPN extension  ──▶ pinned proxy endpoints              │
│    └─ verifier ext.  ──▶ native host ──▶ verification.json   │
└──────────────────────────────────────────────────────────────┘
```

## What it protects against

- **Traffic outside the tunnel.** The namespace has a default-drop output
  chain. Even if the extension crashes or disables its proxy, Firefox cannot
  reach the internet directly. The host-side guard repeats the same policy for
  the veth pair, so a mistake in one layer does not open a path.
- **DNS leaks.** The namespace has no resolver. Required names are resolved on
  the host before lockdown, pinned in a generated `/etc/hosts`, and
  `/etc/resolv.conf` is replaced with a comment-only file. Port 53 is dropped
  even to allowed addresses.
- **IPv6 leaks.** IPv6 is disabled in the namespace and explicitly dropped by
  the output chain.
- **Persistent browser state.** The profile lives on a private tmpfs mounted
  with `noswap`. History, cache, session restore, form data, downloads and
  telemetry are disabled. Teardown unmounts the tmpfs, discarding every byte.
- **A silent tunnel failure.** A small signed verifier extension asks public
  IP-echo endpoints for the browser's exit address through the tunnel. The
  session is declared protected only if that address is public, IPv4, and
  different from the host's measured real address.

## What it does not protect against

- **A malicious or compromised VPN extension.** The extension runs inside
  Firefox with the privileges Firefox gives it. privacyFox pins its digest and
  disables its updates, but it cannot audit the extension's behaviour.
- **A hostile local root user.** The helper runs as root and the host is
  trusted. privacyFox is not a sandbox against the machine's administrator.
- **Website fingerprinting at the network level.** Traffic analysis can still
  infer which sites you visit, even through a proxy.
- **Kernel or Firefox exploits.** The namespace is a network boundary, not a
  full security sandbox.
- **A VPN provider that logs.** The exit address proves the tunnel exists; it
  says nothing about the provider's logging policy.

Read [THREAT-MODEL.md](THREAT-MODEL.md) before relying on this for anything
sensitive.

## Requirements

- Arch Linux (or another distribution with nftables and network namespaces)
- Linux 6.5 or newer for `tmpfs noswap`
- Python 3.11+
- `iproute2`, `nftables`, `util-linux` (`setpriv`, `mount`), `polkit`
- Firefox 128 or newer
- PyQt6

The `privacyfox doctor` command checks all of these and explains how to fix
anything that is missing.

## Install

### From the AUR/package

```sh
makepkg -si
```

The package creates `/etc/firefox/policies`, `/run/netns`,
`/run/privacyfox`, installs the helper, the native-messaging host, the Polkit
action and the desktop entry.

### From a source checkout

```sh
python -m venv .venv
.venv/bin/pip install -e .
scripts/install-dev.sh          # asks for sudo once
export PRIVACYFOX_HELPER=/usr/local/lib/privacyfox/privacyfox-helper
export PRIVACYFOX_NATIVE_HOST=/usr/local/lib/privacyfox/privacyfox-verifier-host
.venv/bin/privacyfox doctor
```

`install-dev.sh` installs a wrapper that runs the helper from this checkout and
a matching Polkit action, so `pkexec` can start it without a packaged build.
If you do not have a signed verifier XPI yet, also set
`PRIVACYFOX_REQUIRE_VERIFICATION=0` for lab sessions. Never use that setting
for real browsing: it removes the only proof that the tunnel works.

## Add an extension profile

privacyFox ships no VPN extension. Pick a free, no-account, auto-connect
extension, download its signed XPI, and write a profile:

```sh
mkdir -p ~/.config/privacyfox/extensions
cp /usr/share/privacyfox/extensions/example.yaml.template \
   ~/.config/privacyfox/extensions/my-vpn.yaml
$EDITOR ~/.config/privacyfox/extensions/my-vpn.yaml
sha256sum my-vpn.xpi
```

Set `PRIVACYFOX_PROFILE_DIR=~/.config/privacyfox/extensions` or install the
profile under `/etc/privacyfox/extensions`. See
[docs/extension-profiles.md](docs/extension-profiles.md) for the full schema.

Extensions that require an account, or that cannot auto-connect, are rejected
at load time. This is deliberate: the ephemeral profile cannot persist a
login, and the kill switch is already closed when the browser starts.

## Use

```sh
privacyfox          # GUI
privacyfox doctor   # dependency and kernel checks
privacyfox list     # available profiles
privacyfox start my-vpn   # foreground session; Ctrl+C closes it
```

In the GUI:

1. Select a profile.
2. Press **Start protected session**. Polkit asks for authorization once.
3. Wait for the status pill to turn green (**Protected**).
4. Press **Run leak test** at any time to compare the real and exit addresses.
5. Press **Stop** to close the browser and remove the namespace, firewall
   tables, veth pair and tmpfs profile.

If verification fails, the session is torn down immediately. The browser is
never left running in an unverified state.

## How verification works

1. The helper measures the host's public IPv4 address directly, ignoring
   proxy environment variables.
2. The verifier extension requests the same information from inside Firefox,
   so the request travels through whatever proxy the VPN extension installed.
3. A native-messaging host writes the answer to `verification.json` in the
   session tmpfs.
4. The helper accepts the answer only if it arrived after its own request, and
   only if the two addresses differ.

The verifier extension has no access to tabs, cookies, history or storage. It
does not set a proxy; the VPN extension under test is the only thing that
decides where its request goes.

## Security properties as invariants

These are the rules the code is built around. They are covered by unit tests
and by the [leak-test runbook](docs/leak-test.md).

| Invariant | Where |
| --- | --- |
| Namespace egress is default-drop | `core/firewall.py` |
| Host guard only matches the veth | `core/firewall.py` |
| DNS is pinned, never resolved in the namespace | `core/dns.py` |
| IPv6 is dropped even to allowed addresses | `core/firewall.py` |
| Profile is tmpfs with `noswap`, or the session refuses to start | `core/profile.py` |
| XPI digest and add-on id are verified before install | `extensions/loader.py` |
| Locked prefs cannot be overridden by a profile | `core/policies.py` |
| Verification is fail-closed | `core/session.py` |
| Panic table is installed before teardown | `core/netns.py` |
| Logs are in-memory only | `logging.py` |

## Development

```sh
.venv/bin/pytest
.venv/bin/ruff check src tests
.venv/bin/mypy src/privacyfox
```

Layout:

```
src/privacyfox/
  config.py            profile schema and resolution
  core/
    firewall.py        pure nftables rule generation
    netns.py           namespace, veth, NAT, guard, teardown
    dns.py             pinned hosts file
    policies.py        Firefox prefs and enterprise policy
    profile.py         ephemeral tmpfs profile
    session.py         start/stop/leak-test orchestration
    verify.py          real vs exit address
    doctor.py          pre-flight checks
  browsers/
    firefox.py         launch specification
    sandbox.py         privileged mount/netns hand-off
  extensions/loader.py XPI inspection and digest checks
  helper/              privileged server and unprivileged client
  gui/                 PyQt6 interface
verifier/              companion extension and native host
tests/                 unit and integration tests
packaging/             PKGBUILD, desktop file, Polkit action
```

## Limitations and honest trade-offs

- The VPN is an extension, not a system tunnel. Other applications on the host
  are not routed through it.
- Free extensions are a trust and availability risk. privacyFox mitigates the
  integrity risk by pinning the XPI and disabling updates, but a pinned
  extension that stops working will stop the session working too.
- Verification depends on public IP-echo endpoints. If they are unreachable,
  the session fails closed rather than assuming success.
- Firefox's fingerprinting resistance is strong but not a guarantee. The
  project deliberately does not randomise per session; a stable, common
  fingerprint is the goal.
- The GUI has no disk logging. Diagnostics are held in memory and can be
  copied to the clipboard on request.

## Repository

https://github.com/dolukadehiterstut/privacyfox

## License

MIT. See [LICENSE](LICENSE).
