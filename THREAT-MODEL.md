# privacyFox threat model

This document states what privacyFox tries to protect, what it assumes, and
where the design stops. It is intentionally conservative: if a claim is not
backed by a mechanism in the code, it does not belong here.

## 1. Summary

privacyFox is a **launcher**. It places Firefox in a network namespace with a
default-deny egress policy and a bubblewrap filesystem sandbox, supplies an
ephemeral tmpfs profile with hardened preferences, installs a pinned VPN
extension, and verifies that the browser's exit address differs from the host's
real address.

It is **not** a system VPN, a sandbox against local root, or a defence against
a malicious VPN provider.

## 2. Assets

| Asset | Why it matters |
| --- | --- |
| The user's real public IP address | Links browsing activity to the user's network |
| DNS queries | Reveal every hostname visited, even over HTTPS |
| Browser state | History, cookies, cache and session restore persist activity |
| Fingerprint | Stable browser properties can re-identify a user across sessions |
| Extension integrity | A tampered extension can exfiltrate or proxy traffic |

## 3. Adversaries

| Adversary | Capability | In scope? |
| --- | --- | --- |
| Network observer on the local link | Sees packets to the VPN endpoint, can block them | Yes, partially |
| Website / third-party script | Runs in the browser, reads fingerprint surface | Yes |
| Malicious VPN extension | Runs with extension privileges inside Firefox | No (trusted but pinned) |
| Malicious local user | Same machine, different account | No |
| Local root / kernel attacker | Full control of the host | No |
| VPN provider | Terminates the tunnel, can log | No (out of scope by design) |
| Physical attacker with disk access | Reads persistent storage | Yes, for browser state |

## 4. Trust boundaries

```
untrusted network
      │
      │  only pinned endpoints, ports 80/443/8080/8443
      ▼
┌─────────────────────────────────────────────┐
│ host (trusted)                              │
│  ┌───────────────────────────────────────┐  │
│  │ netns pf-<id>                         │  │
│  │  ┌─────────────────────────────────┐  │  │
│  │  │ Firefox (unprivileged)          │  │  │
│  │  │  VPN extension (pinned XPI)     │  │  │
│  │  │  verifier extension (pinned)    │  │  │
│  │  └─────────────────────────────────┘  │  │
│  └───────────────────────────────────────┘  │
│  helper (root, one session at a time)       │
└─────────────────────────────────────────────┘
```

- The **host kernel and root** are trusted.
- The **helper** is the only privileged component. It never runs Firefox as
  root; it drops to the desktop user with `setpriv --no-new-privs` and then
  execs `bwrap`.
- The **bubblewrap layer** hides the real home and writable host runtime
  directories. System paths are read-only, `/tmp` is private, and only one
  local display socket (plus Xauthority if needed) is passed through.
- The **VPN extension** is trusted to implement its own tunnel, but its bytes
  are pinned by SHA-256 and its add-on id is checked. Updates are disabled.
- The **verifier extension** is trusted only to report an address. The helper
  independently measures the real address and rejects stale or malformed
  answers.

## 5. Threats and mitigations

### 5.1 Traffic escapes the tunnel

**Threat:** the extension fails to connect, disables its proxy, or the user
opens a page before the tunnel is ready.

**Mitigation:**
- The namespace output chain has `policy drop`.
- Allowed destinations are a set of pinned IPv4 addresses; allowed ports are a
  small set.
- The host guard repeats the policy on the veth pair.
- The browser is started only after both rulesets are installed.
- Verification must succeed before the state becomes `PROTECTED`; otherwise
  the session is torn down.

**Residual risk:** a bug in nftables, the kernel, or the rule generator could
open a path. The ruleset is pure text and unit-tested, and the host guard is a
second, independent layer.

### 5.2 DNS leak

**Threat:** Firefox resolves a hostname through the host resolver or a
configured DoH endpoint, revealing the destination.

**Mitigation:**
- The namespace has no resolver; `/etc/resolv.conf` is comment-only.
- Addresses already pinned in the profile are used directly.
- Host-side resolver answers for unpinned hostnames are accepted only when
  they are contained in the profile-wide allowlist of pinned IPv4 addresses.
  A profile with no pinned addresses cannot bootstrap an allowlist from DNS.
- Accepted answers are pinned in `/etc/hosts` and in the firewall rules.
- Port 53 is dropped for TCP and UDP, even to allowed addresses.
- DoH is disabled and locked in the policy file.

**Residual risk:** an extension that hardcodes an IP address can still connect
to it if that IP is in the allowlist. The allowlist is the trust boundary.
CDN rotation can temporarily break a session; the operator must review and
re-pin changed addresses rather than letting DNS widen the ruleset.

### 5.3 IPv6 leak

**Threat:** traffic uses IPv6 and bypasses IPv4 rules.

**Mitigation:**
- IPv6 sysctls are disabled in the namespace.
- The output chain drops `meta nfproto ipv6`.
- The allowlist rejects IPv6 addresses at configuration time.
- `/etc/hosts` and the resolver contain no IPv6 entries except loopback.

### 5.4 Browser state persists

**Threat:** history, cache, cookies or session restore survive the session.

**Mitigation:**
- The entire profile is a private tmpfs mounted with `noswap`.
- History, disk cache, session restore, form data, downloads history,
  telemetry and safe browsing are disabled in `user.js` and the enterprise
  policy.
- Teardown unmounts the tmpfs, which discards the data.
- Downloads are redirected to the tmpfs and deleted on exit.

**Residual risk:** the user can explicitly save a file outside the tmpfs. That
is a deliberate user action, not a trace left by the browser.

### 5.5 Fingerprinting

**Threat:** a site identifies the browser or the user across sessions.

**Mitigation:**
- In the default non-persona hardening set, `privacy.resistFingerprinting` and
  letterboxing are enabled. The explicit persona selector disables RFP because
  RFP ignores UA overrides, then uses FPP plus the rest of the hardening set.
- WebRTC is disabled with explicit, policy-locked ICE, TURN, mDNS and media
  device preferences. WebGL, gamepads, sensors, battery and performance timing
  are disabled.
- A persona supplies UA, platform, locale, Accept-Language, timezone, maximum
  inner window size and a font allowlist as one coherent selection. The same
  object is used for `user.js` and the browser environment.
- Downloadable fonts are disabled.

**Residual risk:** personas do not change the OS timezone, physical screen, GPU
or installed font set. Firefox still reports the real display size, and a
non-Firefox UA on a Firefox engine creates detectable engine mismatches. RFP is
effective but not perfect; a determined site can still build a statistical
fingerprint from behaviour, timing and the unspoofed signals above. WebRTC
preferences are best-effort and must be verified with the leak-test runbook.

### 5.6 Extension tampering

**Threat:** the XPI on disk is replaced or the extension silently updates.

**Mitigation:**
- Every profile pins a SHA-256 digest and an add-on id.
- The helper verifies both before copying the XPI into the session tmpfs.
- Signature presence is required; release Firefox enforces it anyway.
- `extensions.update.enabled` and `extensions.update.autoUpdateDefault` are
  disabled, and the enterprise policy sets `updates_disabled: true`.
- All other extensions are blocked by `"*": {"installation_mode": "blocked"}`.

**Residual risk:** a pinned extension that is malicious at the pinned version
is still malicious. Pinning protects integrity, not intent.

### 5.7 Verification is fooled

**Threat:** a stale result, a result from the host, or a fabricated file makes
a broken tunnel look healthy.

**Mitigation:**
- The helper measures the real address itself, directly, with proxy
  environment variables disabled.
- The verifier result must be received after the helper's request timestamp.
- The exit address must be public IPv4 and must differ from the real address.
- Any failure tears the session down.

**Residual risk:** both endpoints could be reached through the same proxy if
the extension is misconfigured; comparing addresses is a heuristic, not a
proof of tunnelling.

### 5.8 Crash leaves the network open

**Threat:** the GUI or helper crashes while Firefox is running.

**Mitigation:**
- The sandbox process sets `PR_SET_PDEATHSIG` so Firefox dies with the helper.
- `setpriv --pdeathsig KILL` repeats the guarantee after the privilege drop.
- The helper installs a high-priority `pf_panic` table before removing the
  normal guard.
- The next helper start removes stale namespaces, veth pairs and tables whose
  names match privacyFox prefixes.
- The saved `ip_forward` value is restored on the next start.

### 5.9 Firefox reads or modifies the real home directory

**Threat:** a compromised renderer, malicious page or extension reads SSH
keys, browser profiles or credentials from the desktop user's home, or writes
persistent state there.

**Mitigation:**
- By default the launch spec wraps Firefox in `bwrap` with a new user and PID
  namespace, `--die-with-parent`, `--new-session`, all host capabilities
  dropped and `no_new_privs` set by `setpriv`.
- `/home`, `/root`, `/var`, `/srv`, `/mnt`, `/media` and `/run/user` are masked
  with tmpfs; `/usr`, `/etc`, `/opt`, `/sys` and `/run` are read-only.
- Only the session tmpfs at `/run/privacyfox/<session-id>` is writable. The
  profile remains an ephemeral `noswap` tmpfs inside it.
- Only one local X11 or Wayland socket is bind-mounted. No DBus session bus or
  SSH agent socket is passed. Xauthority, when needed, is bind-mounted at a
  sandbox path rather than exposing the home file.
- Wayland is preferred because the compositor isolates clients. On X11, other
  X clients may inspect windows, clipboard content and input events; the doctor
  emits a visible X11 warning.
- Missing `bwrap` or a failed sandbox start is a hard error. Disabling the
  sandbox requires the explicit `PRIVACYFOX_SANDBOX=none` setting, which is
  warned about in the doctor and GUI.

**Residual risk:** this is not a complete host-compromise boundary. Kernel
exploits, an exposed display socket, or a malicious extension with local access
can still cause harm. On X11, the display socket alone weakens isolation from
other desktop clients. `PRIVACYFOX_SANDBOX=none` removes the filesystem
mitigation entirely.

## 6. Out of scope

- Full protection of the host from Firefox exploits; the bubblewrap layer only
  narrows filesystem access.
- Hiding the fact that the user contacted a VPN endpoint.
- Preventing a VPN provider from logging or correlating traffic.
- Protecting against a compromised kernel, firmware or hypervisor.
- Guaranteeing that a free extension will remain available or functional.
- Anonymity against a global adversary.

## 7. Security invariants

These must remain true for the threat model to hold. They are enforced by
tests where possible and reviewed by hand where not.

1. A session never starts before the namespace and host guard are installed.
2. The host guard never changes the global `forward` policy; it matches only
   the session veth.
3. The allowlist contains only IPv4 addresses and a bounded port set.
4. DNS is unavailable inside the namespace.
5. The profile tmpfs is `noswap` or the session refuses to start.
6. Locked preferences cannot be overridden by a profile.
7. Verification is required by default and fails closed.
8. Teardown installs the panic table before removing any normal table.
9. No component writes logs to disk by default.
10. Firefox never runs as root.
11. Firefox runs under `bwrap` unless `PRIVACYFOX_SANDBOX=none` is explicit.
12. DNS results cannot add addresses outside the profile's pinned allowlist.
13. WebRTC and media-device preferences cannot be overridden by a profile.
