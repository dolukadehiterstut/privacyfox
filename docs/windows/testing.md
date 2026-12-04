# Windows 11 Testing (Draft)

Windows 11 security behavior cannot be fully validated on Linux. Do not mark Windows network-enforcement tests as passed unless executed on Windows 11.

## Automated (this repo / CI where available)
- Python unit tests (`pytest tests/unit`) for config/profile/verification/platform selection logic.
- Windows-specific unit tests should avoid requiring admin/WFP/service runtime.

## Manual / VM-required (Win11 x64)

Record for each test: date, build, admin/non-admin context, preconditions, steps, expected, actual, pass/fail, logs.

### Service / IPC
- Service installs/starts/stops/uninstalls cleanly.
- GUI/user client cannot call privileged operations without authorized pipe access.
- Malformed/oversized/unknown IPC requests are rejected.

### WFP / kill switch
- Provider/sublayer/filters installed transactionally.
- Protected Firefox cannot connect before policy verification.
- Direct outbound blocked when policy requires block.
- Service crash during session does not silently open unrestricted traffic (per chosen crash-resilient design).
- Reboot/upgrade/uninstall leaves no stale privacyFox-owned filters that break networking.

### DNS / IPv6
- DNS allowed only as configured; unauthorized DNS blocked.
- IPv4/IPv6 behavior verified separately.
- No unintended IPv6 fallback when blocked.

### Firefox/profile
- Firefox discovered and launched unelevated.
- Temp profile has restrictive NTFS ACLs.
- Cleanup removes session data; handles crashes; no unsafe path traversal/reparse delete.

### Network changes
- Wi-Fi/Ethernet switch, disconnect/reconnect, adapter changes during active session.

## Current status
- Not executed in this Linux environment.
