# Comparison

This document compares privacyFox with related tools. It is intentionally narrow and honest: privacyFox is a browser launcher with a namespace kill switch, not a general anonymity system.

| Tool | Primary goal | Network scope | Kill switch | Browser state | Fingerprinting posture | Main trade-offs |
| --- | --- | --- | --- | --- | --- | --- |
| **privacyFox** | Run one Firefox session through a pinned VPN extension with fail-closed local controls | Only the launched Firefox process tree | Yes: netns + nftables default drop + host guard | Ephemeral tmpfs profile by default | Hardened prefs, WebRTC lockdown, coherent personas; no anonymity claim | Depends on extension/provider quality; not system-wide; no Tor anonymity |
| **Tor Browser** | Anonymity against network/local observers through Tor | Browser traffic through Tor | Tor Browser's proxying model; not the same as privacyFox netns design | Designed for non-persistent browsing | Strong, uniform fingerprinting resistance is a core goal | Slower; some sites block Tor; different threat model than VPN exit |
| **Mullvad Browser** | Fingerprinting resistance with/without a VPN, in collaboration with Tor Project | Browser traffic as configured (VPN/Tor depends on setup) | Not a privacyFox-style per-session namespace firewall by itself | Privacy-focused profile behavior | Strong anti-fingerprinting focus | Not a VPN extension launcher; does not provide privacyFox's pinned extension endpoint allowlist model |
| **Firejail + VPN** | General sandboxing and/or VPN routing | Depends: Firejail sandbox can be app-scoped; VPN may be system/container scoped | Depends on configuration; easy to misconfigure | Depends on profile/config | Depends on browser and sandbox profile | Powerful but configuration-heavy; security properties vary by profile and are easy to overstate |
| **Whonix** | Strong isolation/anonymity via Tor gateway/workstation VMs | VM/workstation traffic routed through Tor gateway | Network isolation by VM architecture | Depends on VM usage; disposable options possible | Tor Browser in workstation provides strong posture | Heavyweight (VMs), slower, operational complexity |
| **System VPN** | Route device traffic through VPN provider | Usually system-wide or per-app depending on OS/client | Client-dependent; leaks possible during reconnect/config errors | Not browser-profile specific | No browser fingerprinting protections by itself | Protects more apps, but browser state/fingerprinting/leak verification are separate problems |

## When privacyFox is a good fit

- You want **one browser session** isolated from the host network.
- You can use a **no-account, auto-connect** browser VPN extension with pinned endpoints.
- You want **fail-closed** behavior: unverified or misconfigured means not protected.
- You want ephemeral browser state and an inspectable Linux-native implementation.

## When privacyFox is not the right fit

- You need **system-wide** VPN protection for all applications.
- You need **Tor anonymity** properties or strong uniformity against fingerprinting across users.
- You cannot audit/trust the chosen VPN extension or provider.
- You need a solution that claims protection against local root/kernel attackers.

## Honest notes

- **privacyFox vs system VPN:** privacyFox can give stronger *browser-session* kill-switch guarantees for that launched Firefox, but it does not protect other apps.
- **privacyFox vs Tor Browser:** Tor Browser targets anonymity/fingerprinting uniformity through Tor; privacyFox targets isolated VPN-browser sessions. Different goals, different guarantees.
- **privacyFox vs Firejail+VPN:** Firejail can sandbox applications, but privacyFox's value is the integrated fail-closed netns + nftables allowlist + DNS/IPv6/verification workflow. A custom Firejail+VPN setup can be good, but its guarantees depend on exact configuration.
- **No unverified claims:** if a property is not tested or documented in `THREAT-MODEL.md`, treat it as unclaimed.
