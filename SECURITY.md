# Security Policy

## Supported versions

privacyFox is currently in early development (`0.x`). Security fixes are applied to the latest `main` branch and the next tagged release.

| Version | Supported |
| --- | --- |
| `main` | Yes |
| `0.1.x` | Best effort |
| Older releases | No |

## Reporting a vulnerability

Please **do not open a public GitHub issue** for a suspected vulnerability.

Report security issues privately to the maintainers through GitHub's private vulnerability reporting for this repository, if enabled. If private reporting is not available, open a minimal issue asking for a private contact channel **without** disclosing exploit details.

Include:

- affected version/commit
- host distribution and kernel version
- reproduction steps or proof of concept
- expected vs actual behavior
- whether the issue breaks a fail-closed guarantee (DNS, IPv6, firewall, verification, sandbox, XPI pinning)

## Scope notes

The threat model is documented in [`THREAT-MODEL.md`](THREAT-MODEL.md). Issues that are explicitly out of scope there may still be useful hardening reports, but they are not treated as bypasses of a claimed guarantee.

Examples of in-scope reports:

- traffic escaping the namespace/firewall allowlist
- DNS or IPv6 leaks
- verification bypass / false protected state
- XPI digest/add-on ID/signature verification bypass
- sandbox escape through privacyFox launch/configuration bugs
- privilege escalation in the helper/protocol

Examples typically out of scope:

- malicious local root/kernel compromise
- VPN provider logging or malicious exit infrastructure
- fingerprinting signals not claimed to be eliminated
- vulnerabilities in upstream Firefox/extensions outside privacyFox's pinned/launch configuration
