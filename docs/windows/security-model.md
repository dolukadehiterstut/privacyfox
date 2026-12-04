# Windows 11 Security Model (Draft)

This document defines the intended Windows 11 security model for privacyFox. It is a design/implementation target; claims must only be marked complete when code and Windows VM tests verify them.

## Goal

Run a dedicated Firefox session on Windows 11 with an explicit, fail-closed network policy enforced by Windows Filtering Platform (WFP), a minimal privileged service, and a temporary per-session profile. The design preserves privacyFox's Linux philosophy but does **not** claim Linux network-namespace equivalence.

## Trust boundaries

- **Untrusted:** network, web content, extensions not pinned/expected, local non-admin processes.
- **Trusted but constrained:** signed privacyFox Windows service (privileged), Windows kernel/WFP/BFE/SCM, installed Firefox binary chosen by validated path.
- **Unprivileged:** PyQt6 GUI, Firefox browser processes, verifier extension runtime.

## Components

1. **GUI (user):** selects profile, starts/stops session, shows verified state/errors/diagnostics.
2. **Windows service (privileged, narrow):** only component allowed to install/remove privacyFox WFP objects and manage protected-session policy state.
3. **Named-pipe IPC:** local-only, ACL-restricted, versioned allowlisted requests/responses. No arbitrary shell/command/filter injection.
4. **WFP policy engine:** privacyFox provider + sublayer + filters. Transactional, idempotent, auditable.
5. **Firefox launcher/profile manager (user context):** creates temp profile, applies prefs/policies/extensions, launches Firefox unelevated, tracks process tree.

## Required invariants

- No Firefox launch before service confirms policy install + verification.
- Default deny for protected session traffic; only explicit allow rules.
- No silent fallback to unrestricted browsing.
- DNS and IPv6 behavior must be explicit and verified.
- Cleanup removes privacyFox-owned filters/state; never touches unrelated firewall/WFP rules.
- Service/GUI failures produce actionable errors; GUI never shows protected on unverified state.

## WFP design requirements

- Stable GUIDs for provider/sublayer; versioned names/descriptions.
- Use FWPM transactions for policy changes.
- Layers to evaluate/use minimally (ALE_AUTH_CONNECT_V4/V6 first; add ALE_AUTH_RECV_ACCEPT_V4/V6 or others only with justification/tests).
- Conditions based on app identity (AppID) and session/process tracking metadata; avoid global blocks.
- Permit only pinned endpoint IPs/ports required by profile and verification endpoints. DNS ports restricted by policy.
- Explicit IPv6 policy: block IPv6 for protected session unless a verified allow mode is implemented.
- Crash-resilient kill switch: service crash must not silently permit direct traffic for active protected session. Persistent policy must be recoverable on restart/reboot and removable on uninstall.

## IPC (planned)

Named pipe: `\\.\pipe\privacyfox-v1` (name versioned).

Allowed operations (initial):
- `ping` / `get_status`
- `start_session_policy` (validated session id, Firefox app identity/path hash, allowed endpoints/ports, dns/ipv6 mode)
- `verify_session_policy`
- `stop_session_policy`
- `cleanup_stale`
- `get_diagnostics`

Security controls:
- Pipe DACL allows only current interactive user/SYSTEM/Admins as needed; reject others.
- Service verifies caller SID and session ownership.
- Strict schema, max sizes, timeouts, integer/range/path validation.
- No raw WFP filter payloads from GUI.

## DNS and IPv6

- DNS must not silently fall back to system resolver outside the selected policy.
- Windows DNS behavior differs from Linux namespace model; DoH/browser behavior must be tested.
- IPv6 blocked by policy when unsupported; never claim IPv6 protection based on IPv4-only tests.

## Profile/storage

- Per-session directory under user-local temp/appdata privacyFox runtime.
- Restrictive NTFS ACL (user + SYSTEM/Admin as required, no broad Users access).
- No reparse-point/junction traversal during cleanup.
- Deletion is best-effort cleanup, not secure SSD erasure.

## Out of scope / non-claims

- Not a system VPN or anonymity network.
- No protection against compromised Windows kernel/admin/malware with equal or higher privilege.
- No claim of perfect fingerprinting resistance.
- No claim of secure erase on SSDs.
- No claim of leak-proof browsing from a single IP check.
