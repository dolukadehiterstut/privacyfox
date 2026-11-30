# Changelog

All notable changes to this project should be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once releases are tagged.

## [Unreleased]

### Added
- Explicit WebRTC/media-device hardening preferences, locked in `user.js` and enterprise policy.
- Coherent fingerprint personas carrying UA, platform, timezone, locale, Accept-Language, window size and font allowlist; same persona used for `user.js` and browser environment.
- DNS resolver allowlist validation: resolver answers are accepted only when already pinned in the profile allowlist; missing/empty/unpinned results fail closed.
- Doctor display check with Wayland OK and visible X11 warning.
- Manual WebRTC/DNS/X11 leak-test guidance and threat-model limitations.
- Repository security policy, changelog, comparison, extension profile, and leak-testing documentation.

### Changed
- README Quick Start now documents the secure verification-default path; `PRIVACYFOX_REQUIRE_VERIFICATION=0` moved to a clearly separated development/lab-only section.

### Security
- `media.navigator.enabled` is disabled and locked as part of the WebRTC/media hardening set.
- CDN/DNS rotation no longer widens the firewall allowlist automatically.

## [0.1.0] - Unreleased

Suggested initial tagged release. Before tagging `v0.1.0`, verify:

- Signed verifier XPI and `.sha256` sidecar are published/installed as documented.
- All privileged integration checks pass on a supported kernel.
- Leak-testing table in `docs/leak-testing.md` is completed for supported profiles.
- Packaging metadata and repository URLs are final.

### Added
- Firefox launcher with dedicated network namespace and default-drop nftables kill switch.
- Host-side guard rules, IPv6 disable/drop, DNS pinning, and fail-closed verification model.
- Ephemeral tmpfs profile with hardened Firefox preferences and enterprise policies.
- Pinned XPI/add-on ID verification for extension profiles.
- Bubblewrap filesystem sandbox with fail-closed default.
- PyQt6 GUI, CLI, doctor checks, and unit/integration test suite.
