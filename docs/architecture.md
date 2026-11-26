# Architecture

privacyFox is split into an unprivileged front end, a small privileged helper,
and a set of pure functions that generate security-critical configuration.

```
┌──────────────┐   line-delimited JSON    ┌──────────────────┐
│ GUI / CLI    │ ◀──────────────────────▶ │ helper (root)    │
│ (user)       │        over pkexec stdio │                  │
└──────────────┘                          └────────┬─────────┘
                                                   │
                        ┌──────────────────────────┼──────────────────────────┐
                        │                          │                          │
                   ┌────▼─────┐             ┌──────▼──────┐            ┌──────▼──────┐
                   │ netns +  │             │ tmpfs       │            │ Firefox     │
                   │ nftables │             │ profile     │            │ launcher    │
                   └──────────┘             └─────────────┘            └─────────────┘
```

## Module map

| Module | Responsibility | Privileged? |
| --- | --- | --- |
| `constants.py` | Fixed names, paths, ports, timeouts | No |
| `errors.py` | Exception hierarchy | No |
| `models.py` | Frozen data structures | No |
| `config.py` | YAML profile schema, validation, resolution | No |
| `core/firewall.py` | Pure nftables ruleset generation | No |
| `core/netns.py` | Namespace/veth/NAT lifecycle | Yes |
| `core/dns.py` | Pinned hosts and resolver files | No |
| `core/policies.py` | Firefox prefs and enterprise policy | No |
| `core/profile.py` | Ephemeral tmpfs profile and XPI install | Yes |
| `core/session.py` | Orchestration and fail-closed cleanup | Yes |
| `core/verify.py` | Real vs exit address comparison | No |
| `core/doctor.py` | Pre-flight checks | No |
| `browsers/firefox.py` | Launch specification and process control | No |
| `browsers/sandbox.py` | Mount namespace, setns, `setpriv` exec | Yes |
| `extensions/loader.py` | XPI inspection, digest and id checks | No |
| `helper/daemon.py` | Protocol server, one session at a time | Yes |
| `helper/client.py` | Unprivileged client and callbacks | No |
| `helper/protocol.py` | JSON message encoding | No |
| `gui/` | PyQt6 window, bridge and theme | No |

## Startup sequence

The order is security-relevant. Each step assumes the previous one succeeded.

1. **Resolve the profile on the host.** Every hostname in the profile is
   resolved before any lockdown. The answers are frozen into the profile
   object.
2. **Measure the real address.** The helper contacts an IP-echo endpoint
   directly, ignoring proxy environment variables. If this fails and
   verification is required, the session does not start.
3. **Create the tmpfs profile.** A private tmpfs with `noswap` is mounted at
   `/run/privacyfox/<session-id>`. `user.js`, `policies.json`, the pinned hosts
   file and both XPI archives are written and made read-only.
4. **Create the namespace.** `ip netns add pf-<id>`, a veth pair, addresses and
   a default route inside the namespace. IPv6 is disabled.
5. **Install the namespace ruleset.** Default-drop input/forward/output,
   loopback and established traffic allowed, DNS dropped, pinned addresses and
   ports allowed.
6. **Install the host guard.** A separate table that matches only the veth
   pair and only permits pinned destinations through the detected uplink.
7. **Enable IPv4 forwarding and install NAT.** The previous `ip_forward` value
   is saved so it can be restored.
8. **Launch Firefox.** A JSON launch specification is written to the tmpfs.
   A small root process creates a private mount namespace, joins the network
   namespace, bind-mounts `/etc/hosts`, `/etc/resolv.conf`,
   `/etc/firefox/policies` and UTC, then `exec`s `setpriv` to drop privileges
   and start Firefox.
9. **Verify.** The helper asks the verifier extension for the exit address and
   waits for a fresh answer. Success moves the state to `PROTECTED`; failure
   tears everything down.

## Teardown sequence

Teardown is the reverse of startup and is written to be safe to call twice.

1. Stop Firefox (SIGTERM to the process group, then SIGKILL after a grace
   period).
2. Install the `pf_panic` table at priority `-200`, which drops everything from
   and to the veth pair.
3. Delete the namespace ruleset, host guard and NAT table.
4. Delete the veth pair and the namespace.
5. Restore the previous `ip_forward` value.
6. Unmount the tmpfs and remove the session directory.

If any step fails, the remaining steps still run and the errors are collected
into a `TeardownError`.

## State machine

```
IDLE ──▶ PREPARING ──▶ CONNECTING ──▶ VERIFYING ──▶ PROTECTED
  ▲           │              │             │            │
  │           └──────────────┴─────────────┴────────────┘
  │                          │
  └──── STOPPING ◀───────────┘
                              │
                           ERROR
```

Anything other than `PROTECTED` means the browser is not running or is running
inside a namespace that has not been verified. `ERROR` is always the result of
a fail-closed path.

## Protocol

The GUI starts the helper with `pkexec` and speaks newline-delimited JSON over
stdin/stdout. There is no socket, no authorization cookie and no network
listener.

Requests:

```json
{"id": 1, "command": "start", "profile": "my-vpn", "environment": {"DISPLAY": ":0"}}
{"id": 2, "command": "stop"}
{"id": 3, "command": "status"}
{"id": 4, "command": "leak_test"}
{"id": 5, "command": "logs"}
{"id": 6, "command": "shutdown"}
```

Responses are `{"id": N, "ok": true, "result": ...}` or
`{"id": N, "ok": false, "error": "..."}`. Unsolicited events carry an `event`
key: `status`, `verification` or `log`.

The helper accepts only `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY` and
`XDG_RUNTIME_DIR` from the environment, validates them, and ignores everything
else.

## Why a namespace instead of a TUN device

A TUN-based VPN would require a root daemon, routing table changes and a
system-wide kill switch. That is a larger attack surface and it changes the
host's networking for every application.

A namespace is local to the browser process tree. It fails closed by default,
it is easy to inspect (`ip netns exec pf-<id> nft list ruleset`), and it is
easy to remove. The trade-off is that only Firefox is protected; other
applications keep using the host network.

## Why a verifier extension instead of Marionette

Firefox's remote debugging protocol (Marionette) can read the browser's
address, but enabling it sets `navigator.webdriver = true`, which is itself a
fingerprint and can change site behaviour. A tiny companion extension that
only fetches an IP-echo endpoint has a much smaller surface and no effect on
the pages the user visits.

## Why the allowlist includes data endpoints

A profile that only allows the extension's bootstrap/control hostname will
connect successfully and then fail to proxy any traffic, because the proxy
data endpoints are different addresses. Both must be allowed, and both must be
pinned. This is why the profile schema requires an explicit endpoint list
rather than guessing from the extension's manifest.
