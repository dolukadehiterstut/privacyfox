# Windows 11 Port Audit (Phase 1)

Date: 2026-12-04
Branch inspected: `main` (`65f5d34` at audit start)

## Summary

privacyFox is a Linux-only, PyQt6-based Firefox launcher that creates a dedicated network-namespace session with default-drop nftables egress, pinned DNS/endpoint allowlists, an ephemeral tmpfs profile, hardened Firefox policies/preferences, pinned extension verification, and host-side exit-IP verification. It is not a system VPN.

## Existing Linux security model (as implemented)

- **Privilege boundary:** GUI/CLI runs as desktop user. Privileged helper runs as root via `pkexec` and exposes an allowlisted stdio JSON protocol (`ping/start/stop/status/leak_test/logs/shutdown`).
- **Session lifecycle:** `IDLE -> PREPARING -> CONNECTING -> VERIFYING -> PROTECTED -> STOPPING -> IDLE/ERROR`; failures clean up and fail closed.
- **Network enforcement:** per-session netns/veth (`pf-<id>`), namespace nftables default-drop table, host guard table, NAT table, panic table (installed first during teardown). DNS port 53 blocked; only pinned IPv4 endpoints/ports allowed; IPv6 disabled/dropped.
- **DNS:** no resolver in namespace; host resolves/pins allowed endpoints before lockdown; unpinned resolver answers rejected; `/etc/hosts` and comment-only `/etc/resolv.conf` bind-mounted.
- **Profile:** private tmpfs (`noswap`, `noexec`, `nosuid`, `nodev`) per session; root-owned read-only config/XPI inputs; user-owned writable profile/runtime dirs; cleanup unmounts/removes.
- **Browser launch:** root launcher creates private mount namespace, joins netns, bind-mounts hosts/resolv/policies, drops privileges/caps with `setpriv`, executes bwrap+Firefox as unprivileged user.
- **Verification:** host measures real public IPv4 directly (no proxy env); verifier extension/native host reports exit IP; session is protected only when fresh exit IP is public and differs from real IP.
- **Limitations already documented:** not a system VPN, no protection against malicious local root/admin, fingerprinting not perfect, no secure SSD erasure guarantee.

## Portability assessment

| Area | Reuse | Notes |
|---|---|---|
| Profile schema/validation, endpoint pinning, verification logic, models/errors/logging | High | Mostly reusable with platform path adjustments. |
| PyQt6 GUI structure | Medium/High | Reuse layout/state model; add Windows service/WFP/DNS/IPv6 diagnostics. |
| Firefox prefs/policies, XPI verification | High | Reuse; Windows Firefox policy path/registration differs. |
| Session orchestration | Medium | Needs platform backend abstraction; Linux netns/tmpfs/setpriv/bwrap assumptions must be isolated. |
| netns/nftables/sysctl/mount/setpriv/bwrap | None | Linux-only; replace with Windows service + WFP + Windows process/profile handling. |
| Helper IPC | Medium | Protocol concept reusable; transport becomes named pipe to Windows service with ACL/SID checks. |
| Doctor/packaging/tests | Low/Medium | Need Windows-specific checks, installer/service scripts, VM security tests. |

## Windows 11 target architecture

- **Shared Python core:** config, models, verification, policy/profile generation, GUI, diagnostics.
- **Linux backend:** existing implementation preserved behind adapter.
- **Windows backend:** Python client + Windows system integration; no direct privileged network changes from GUI.
- **Native Windows service (Rust preferred):** owns WFP provider/sublayer/filter lifecycle, session policy state, cleanup/recovery, and strict named-pipe IPC.
- **WFP enforcement:** dedicated provider/sublayer, transactional/idempotent filters, default-deny for protected Firefox app identity/process tree, explicit allow rules for pinned endpoints/ports, DNS/IPv6 handling, crash-resilient kill-switch behavior, safe uninstall/recovery.
- **Firefox on Windows:** discover standard installs/registry, validate executable, launch unelevated as interactive user, dedicated temp profile with NTFS ACLs, track process tree.

## Security risks

1. Overclaiming Linux-equivalent isolation (WFP != netns).
2. Kill-switch gap if dynamic WFP objects disappear on service crash.
3. Process identity/tree mismatch allows leak or over-blocking.
4. DNS leaks via DoH/Windows resolver paths.
5. IPv6 dual-stack leaks.
6. IPC/service privilege escalation or unsafe command surface.
7. Unsafe temp-profile ACLs/cleanup or stale WFP filters breaking networking.
8. Verification false confidence (exit IP difference is not proof of no leaks).

## Phased plan

1. Audit/design artifacts.
2. Platform abstraction (keep Linux behavior).
3. Windows service + named-pipe IPC skeleton.
4. WFP provider/sublayer + fail-closed policy engine.
5. DNS/IPv6 enforcement.
6. Firefox/profile/extension integration on Windows.
7. Verification/diagnostics.
8. GUI wiring.
9. Packaging/install/uninstall/recovery.
10. VM security tests, docs, final review.

## Unresolved questions requiring product/security decision

- Enforcement identity: AppID/path-only vs tracked process tree/job.
- Supported Windows Firefox channels (Stable/ESR/MSIX/Store).
- DNS strictness when extension/DoH behavior conflicts with endpoint pinning.
- IPv6 default: blocked by default for protected session (recommended).
- Crash-resilient persistent policy UX/recovery tradeoff.
- Service account least-privilege model on Win11.
- Session concurrency (global/per-user/single).
- Code signing / release distribution.
- RAM-backed profile requirement vs documented temp-dir limitation.
