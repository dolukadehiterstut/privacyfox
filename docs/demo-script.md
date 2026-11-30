# Demo recording script

This is a step-by-step script for recording a privacyFox demo. It is written for a real Linux desktop with the secure verification path configured. Do **not** fake privileged/network/VPN behavior.

## Before recording

1. Use a disposable VM or test machine. Do not show personal accounts, browser history, or real private IP/location details you do not want recorded.
2. Install dependencies and privacyFox from source or package.
3. Ensure secure verification is configured:
   - signed `verifier.xpi` installed
   - `privacyfox-verifier-host` installed
   - `PRIVACYFOX_REQUIRE_VERIFICATION` is **unset** or `1`
4. Run:

   ```sh
   privacyfox doctor
   ```

   Confirm there are no `✗` failures. Warnings are acceptable only if you explain them on recording (for example X11 warning).

5. Prepare a terminal window and the GUI window. Set font size large enough for recording.
6. Have a leak-test site ready: `https://api.ipify.org?format=text`, `https://browserleaks.com/webrtc`, or another reputable test page.

## Recording flow

### Scene 1 — Launch

1. In terminal, show the command:

   ```sh
   privacyfox gui
   ```

2. If Polkit prompts for authentication, show the prompt briefly and authenticate.
3. Wait for the main window to appear.

**Voiceover/text:** "privacyFox launches Firefox inside an isolated network namespace with a fail-closed firewall."

### Scene 2 — Select profile and persona

1. In the profile dropdown, select the VPN extension profile (for example `1VPN` if present).
2. In the Fingerprint persona dropdown, show `Random (Firefox)` selected.
3. Briefly open the dropdown to show available personas, then return to `Random (Firefox)`.

**Voiceover:** "The profile defines the pinned extension and allowed endpoints. The fingerprint persona applies coherent browser-visible values."

### Scene 3 — Start protected session

1. Click **Start protected session**.
2. Show the status transition: Preparing/Connecting/Verifying/Protected (wording may vary by UI state).
3. Wait until the status pill shows **Protected**.
4. Show the Exit IP field populated. Keep Origin IP hidden unless you intentionally reveal it.

**Voiceover:** "The session becomes protected only after verification succeeds. If verification fails, privacyFox fails closed."

### Scene 4 — Leak test

1. Click **Leak test** in the GUI.
2. Show the result message indicating pass/fail.
3. In the launched Firefox session, open `https://api.ipify.org?format=text`.
4. Show that the reported IP matches the Exit IP / tunnel exit, not the host origin IP.

**Voiceover:** "The leak test compares the real host address with the browser exit address."

### Scene 5 — WebRTC / DNS sanity (optional but recommended)

1. Open `about:policies` and show locked privacy/security preferences.
2. Open a WebRTC leak test page.
3. Show no local/public WebRTC candidate leak.

**Voiceover:** "WebRTC and media-device prefs are explicitly disabled and locked. DNS is pinned before lockdown; port 53 is blocked inside the namespace."

### Scene 6 — New fingerprint

1. In the privacyFox GUI, click **New fingerprint**.
2. Confirm the session restarts.
3. Wait until status returns to **Protected**.
4. Show that a new session identity is active (and Exit IP may change depending on provider behavior).

**Voiceover:** "New fingerprint tears down the old ephemeral session and starts a fresh one."

### Scene 7 — Stop and cleanup

1. Click **Stop**.
2. Show status returning to idle/stopped.
3. Optionally show terminal cleanup/no stale namespace with:

   ```sh
   ip netns list | grep pf-
   ```

**Voiceover:** "Stopping removes the namespace, firewall rules, and ephemeral profile."

## Recording notes

- Do not claim "anonymous" or "untraceable".
- Do not show `PRIVACYFOX_REQUIRE_VERIFICATION=0` unless the recording is explicitly labeled as a development/lab demo.
- If a check fails, record the failure honestly and stop; do not edit around fail-closed behavior.
- Mention limitations: browser-session only, extension/provider trust, fingerprinting reduced not eliminated.
