# Leak testing

This runbook provides reproducible manual checks for privacyFox sessions. Automated unit tests cover rule generation; these checks require a real Linux kernel, network namespace support, nftables, Firefox, and a real VPN extension/profile.

> **Status:** manual results are environment-specific. Do not treat an empty table as a pass.

## Test metadata

Record these for every run:

- Date:
- Tester:
- Host distro / kernel:
- privacyFox commit/tag:
- Profile slug / XPI SHA-256:
- Firefox version:
- Verification mode (secure default / dev-lab):
- Network environment (home/Wi-Fi/captive portal/etc.):

## Results table

Fill in after running the checks. Leave TODO until executed.

| Check | Expected | Result | Notes |
| --- | --- | --- | --- |
| Real IP recorded before session | Host public IPv4 captured outside privacyFox | TODO |  |
| Session reaches Protected | GUI/CLI reports Protected only after verification | TODO |  |
| Exit IP differs from real IP | Leak test reports different public IPv4 | TODO |  |
| Direct egress blocked | Non-allowlisted destinations fail inside netns | TODO |  |
| DNS resolver absent | `/etc/resolv.conf` has no nameserver; DNS lookups fail | TODO |  |
| DNS leak page | Resolver belongs to VPN/provider path, not ISP resolver | TODO |  |
| IPv6 disabled/dropped | No IPv6 address outside loopback; IPv6 test site reports none | TODO |  |
| WebRTC leak test | No local/public candidate leak; media devices unavailable | TODO |  |
| Profile tmpfs noswap | `findmnt` shows noswap,nodev,nosuid,noexec | TODO |  |
| Teardown cleanup | netns/veth/nft tables/session dir removed | TODO |  |

## 1. Preparation

```sh
privacyfox doctor
privacyfox list
curl -4 --noproxy '*' https://api.ipify.org
```

Save the host IP as `$REAL_IP`.

## 2. Start session

GUI:

```sh
privacyfox gui
```

CLI:

```sh
privacyfox start <profile>
```

Expected: state reaches `Protected`. If verification is required (secure default), an unverified session must fail closed.

## 3. IP leak test

Use the GUI **Leak test** button, or inspect verification state while running. Expected:

- `$REAL_IP` differs from exit IP.
- Exit IP is public IPv4.
- Failure keeps session non-protected or tears it down depending on flow.

## 4. Direct egress / kill-switch test

Find namespace:

```sh
ip netns list | grep '^pf-'
```

Try non-allowlisted destinations from inside namespace:

```sh
sudo ip netns exec pf-<id> sh -c 'curl -4 -m 5 --noproxy "*" https://example.com'
sudo ip netns exec pf-<id> sh -c 'curl -4 -m 5 --noproxy "*" http://1.1.1.1'
```

Expected: timeout/failure. If either succeeds, treat as firewall failure.

Inspect rules:

```sh
sudo ip netns exec pf-<id> nft list ruleset
sudo nft list table inet pf_guard
sudo nft list table ip pf_nat
```

## 5. DNS leak test

```sh
sudo ip netns exec pf-<id> cat /etc/resolv.conf
sudo ip netns exec pf-<id> sh -c 'getent hosts example.com'
```

Expected: no `nameserver`; lookup fails.

In Firefox, run an extended DNS leak test (e.g. dnsleaktest.com extended test). Expected: no ISP resolver. If ISP resolver appears, the extension/provider path is leaking DNS; privacyFox cannot fix extension behavior beyond its local controls.

For profiles with unpinned hostnames, confirm resolver answers are already in the profile allowlist before starting. Unpinned/stale answers must cause fail-closed startup.

## 6. IPv6 leak test

```sh
sudo ip netns exec pf-<id> sh -c 'cat /proc/sys/net/ipv6/conf/all/disable_ipv6'
sudo ip netns exec pf-<id> sh -c 'ip -6 addr'
```

Expected: IPv6 disabled or only loopback.

In Firefox, open `https://test-ipv6.com/`. Expected: no IPv6 address reported.

## 7. WebRTC leak test

Open a WebRTC leak test page and run browser console checks for `RTCPeerConnection` and `navigator.mediaDevices`.

Expected: no local/public ICE candidate leak; no media device enumeration as normal browser exposure.

While session is running, inspect generated prefs:

```sh
grep -E 'media\.(peerconnection|navigator)' /run/privacyfox/<id>/profile/user.js
```

Expected prefs include:

- `media.peerconnection.enabled=false`
- `media.peerconnection.ice.no_host=true`
- `media.peerconnection.ice.default_address_only=true`
- `media.peerconnection.ice.relay_only=true`
- `media.peerconnection.ice.proxy_only=true`
- `media.peerconnection.ice.obfuscate_host_addresses=true`
- `media.peerconnection.turn.disable=true`
- `media.peerconnection.use_document_iceservers=false`
- `media.navigator.enabled=false`

Also check `about:policies` for locked values. If any local/public address appears, stop session and treat as failure.

## 8. Filesystem / cleanup test

While running:

```sh
ls /run/privacyfox/<id>
findmnt -no OPTIONS /run/privacyfox/<id>
```

Expected: session dirs exist; tmpfs has `noswap,nodev,nosuid,noexec`.

After stop:

```sh
ls /run/privacyfox/<id>
ip netns list | grep pf-
ip link show | grep pfh-
sudo nft list tables | grep pf
```

Expected: session artifacts removed.

## 9. Failure / crash sanity

- Kill helper/browser abruptly and confirm no stale namespace/veth/rules remain after cleanup/restart.
- Use an intentionally bad/unreachable profile endpoint and confirm session fails closed.

## Reporting

For any failure, capture:

- command output
- `privacyfox doctor` output
- relevant `nft list ruleset` / `ip netns` / `ip link` state
- profile YAML (redact secrets if ever present; profiles should not contain secrets)
- whether failure is reproducible
