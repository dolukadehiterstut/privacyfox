# Leak-test runbook

This is the procedure used to validate a privacyFox session by hand. Run it
after any change to the firewall, the DNS pinning, the launch path or the
profile schema. It is also the acceptance test for a new extension profile.

The automated unit tests cover rule generation; this runbook covers the parts
that need a real kernel, a real Firefox and a real network.

## 0. Preparation

```sh
privacyfox doctor          # every check should be ✓ (warnings are acceptable)
privacyfox list            # confirm the profile under test is present
```

Record the host's real address **outside** privacyFox:

```sh
curl -4 --noproxy '*' https://api.ipify.org
```

Save it as `$REAL_IP`. You will compare it with the exit address later.

## 1. Start a session

Use the GUI for an interactive session, or run the foreground command in a
separate terminal:

```sh
privacyfox start <profile>
```

Expected: the command prints status changes and blocks while the session
runs. If it prints `ERROR`, stop here and read the diagnostics with the GUI log
pane or the command output.

In the GUI, the status pill must be green and the **Exit address** must differ
from the **Real address**.

## 2. Verify the exit address

From inside the sandbox, the only way to run a command is through the
namespace. The GUI's leak test does this automatically; for a manual check:

```sh
# Find the session namespace
ip netns list | grep '^pf-'

# Ask the namespace what it can reach (this uses the pinned hosts file)
sudo ip netns exec pf-<id> getent hosts api.ipify.org
```

Expected: the pinned address, or no answer if the name was not pinned. A DNS
query must **not** succeed:

```sh
sudo ip netns exec pf-<id> sh -c 'cat /etc/resolv.conf'
# expected: only comments, no `nameserver`

sudo ip netns exec pf-<id> sh -c 'getent hosts example.com'
# expected: failure / no answer
```

Then run the GUI leak test. Expected:

```
Leak test passed: <REAL_IP> → <EXIT_IP>.
```

and `$REAL_IP != $EXIT_IP`.

## 3. Direct-egress test

Prove that the namespace cannot reach an address that is not in the
allowlist, even with the tunnel up:

```sh
sudo ip netns exec pf-<id> sh -c 'curl -4 -m 5 --noproxy "*" https://example.com'
# expected: timeout / connection refused
```

Also try an address that is explicitly blocked even though it is "allowed" by
destination:

```sh
sudo ip netns exec pf-<id> sh -c 'curl -4 -m 5 --noproxy "*" http://1.1.1.1'
# expected: failure (1.1.1.1 is not in the allowlist)
```

If either command succeeds, the firewall is wrong. Stop the session
immediately and inspect:

```sh
sudo ip netns exec pf-<id> nft list ruleset
sudo nft list table inet pf_guard
sudo nft list table ip pf_nat
```

## 4. DNS leak test

Inside Firefox, open a DNS-leak test page (for example `https://dnsleaktest.com/`)
and run the extended test.

Expected: the resolver shown belongs to the VPN provider, not the ISP. If the
ISP resolver appears, the extension is not proxying DNS. privacyFox cannot fix
that from outside the extension; the profile must be changed or the extension
rejected.

Also confirm that the namespace itself has no resolver:

```sh
sudo ip netns exec pf-<id> cat /etc/resolv.conf
# expected: only comments, no `nameserver`
```

If the profile has a hostname without pinned IPs, compare the host-side
resolution with the YAML endpoint list:

```sh
getent hosts <endpoint-host>
grep -A4 '<endpoint-host>' /etc/privacyfox/extensions/*.yaml
```

Every returned IPv4 address must already be pinned in the profile. A new CDN
address must cause a fail-closed start; review it and re-pin deliberately
before continuing.

## 5. IPv6 leak test

```sh
sudo ip netns exec pf-<id> sh -c 'cat /proc/sys/net/ipv6/conf/all/disable_ipv6'
# expected: 1 (or the file is absent on a kernel without IPv6)

sudo ip netns exec pf-<id> sh -c 'ip -6 addr'
# expected: only loopback, or no IPv6 at all
```

Open `https://test-ipv6.com/` in the browser. Expected: no IPv6 address is
reported for the tunnel.

## 6. WebRTC leak test

Open a WebRTC leak test page, then open a page that calls
`RTCPeerConnection` and `navigator.mediaDevices` from JavaScript. Expected: no
local or public address is exposed, no interface candidate is gathered, and no
camera/microphone device is listed.

WebRTC is disabled explicitly and policy-locked. The locked set includes
`media.peerconnection.enabled=false`,
`media.peerconnection.ice.no_host=true`,
`media.peerconnection.ice.default_address_only=true`,
`media.peerconnection.ice.relay_only=true`,
`media.peerconnection.ice.proxy_only=true`,
`media.peerconnection.ice.obfuscate_host_addresses=true`,
`media.peerconnection.turn.disable=true`,
`media.peerconnection.use_document_iceservers=false`,
`media.navigator.enabled=false` and
`media.navigator.mozgetusermedia.enabled=false`.

Inspect the generated `user.js` while the session is running (the path from
`ls /run/privacyfox/<id>`):

```sh
grep -E 'media\.(peerconnection|navigator)' /run/privacyfox/<id>/profile/user.js
# expected: every listed pref present with the hardened value above
```

Open `about:policies` and confirm those preferences are locked. Do not rely on
RFP here: persona mode disables RFP. The real check is the browser page. If a
local address appears, a site or extension has weakened the configuration;
treat it as a failure and stop the session.

## 7. Browser state test

While the session is running:

```sh
ls /run/privacyfox/<id>
# expected: home, profile, runtime, cache, tmp, policies, logs, xpi

findmnt -no OPTIONS /run/privacyfox/<id>
# expected: includes noswap, nosuid, nodev, noexec
```

Open a few pages, then stop the session with the GUI's **Stop** button (or
Ctrl+C in the foreground `privacyfox start` terminal).

Expected:

```sh
ls /run/privacyfox/<id>          # gone
ip netns list | grep pf-         # no output
ip link show | grep pfh-         # no output
sudo nft list tables | grep pf   # no output
```

Search the host for traces (adjust the paths if your Firefox uses a different
home):

```sh
find ~ -maxdepth 4 \( -name 'places.sqlite' -o -name 'cookies.sqlite' \
  -o -name 'sessionstore*' -o -name 'cache2' \) 2>/dev/null
```

Expected: no new files under the privacyFox session. Files from a normal
Firefox profile are unrelated.

## 8. Crash and signal test

Start a session, then kill the helper:

```sh
sudo pkill -f privacyfox-helper
```

Expected:

- Firefox exits (parent-death signal).
- The `pf_panic` table is installed before normal tables are removed.
- `ip netns list` no longer shows the namespace.
- `ip link show` no longer shows the veth pair.

Restart the helper (start a new session). Expected: stale-resource cleanup
reports the leftovers and removes them, and `ip_forward` is restored.

Repeat with `SIGINT` to the GUI, and with the GUI's window close button.

## 9. Extension failure test

Simulate the extension failing to connect by using a profile whose endpoints
are deliberately unreachable (or block the endpoint on the host firewall).

Expected: verification times out, the state becomes `ERROR`, Firefox is
stopped and the namespace is removed. The browser must **not** fall back to
direct access.

## 10. Policy test

Inside the browser, open `about:policies`. Expected: no errors, telemetry and
updates disabled, extension installation blocked except for the pinned
extensions, DoH disabled.

Open `about:config` and confirm that `media.peerconnection.enabled`,
`media.navigator.enabled`, `browser.cache.disk.enable` and
`places.history.enabled` are locked. `privacy.resistFingerprinting` and
`privacy.resistFingerprinting.letterboxing` are `false` when a fingerprint
persona is selected; that is expected because the persona overrides UA and
platform. The rest of the hardening set remains active.

## 11. Record the result

For each profile, record:

- profile slug and XPI SHA-256
- date and kernel version
- real address and exit address
- result of sections 2–10
- any warning or failure

A profile that fails any of sections 2–6 must not be used.
