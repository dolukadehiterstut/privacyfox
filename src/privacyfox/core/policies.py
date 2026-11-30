"""Firefox hardening preferences and enterprise policies.

Two layers are used:

``user.js``
    Written into the ephemeral profile.  It carries the full hardening set
    and is read on every start.

``policies.json``
    Bind-mounted over ``/etc/firefox/policies/policies.json`` inside the
    browser's mount namespace.  It disables telemetry, studies, updates,
    safe browsing and the password manager, pins the extension installation
    to a local XPI, and locks the most important preferences so that a
    compromised page cannot talk the user into weakening them.

The policy file is generated per session because the XPI paths contain the
session id.  It never touches persistent storage.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from privacyfox.constants import (
    FIXED_LANGUAGE,
    INSPECTOR_ADDON_ID,
    UBLOCK_ADDON_ID,
    VERIFIER_ADDON_ID,
)
from privacyfox.errors import ConfigError
from privacyfox.models import ExtensionProfile

_LOG = logging.getLogger(__name__)

#: Preferences that a profile may not override.  These are the load-bearing
#: parts of the threat model: RFP, letterboxing, no WebRTC, no disk cache, no
#: history, no telemetry and no extension updates.
LOCKED_PREFERENCES: frozenset[str] = frozenset(
    {
        "app.update.auto",
        "app.update.enabled",
        "browser.cache.disk.enable",
        "browser.cache.offline.enable",
        "browser.formfill.enable",
        "browser.sessionstore.enabled",
        "browser.sessionstore.resume_from_crash",
        "datareporting.healthreport.uploadEnabled",
        "datareporting.policy.dataSubmissionEnabled",
        "extensions.update.enabled",
        "extensions.update.autoUpdateDefault",
        "geo.enabled",
        "media.navigator.enabled",
        "media.navigator.mozgetusermedia.enabled",
        "media.peerconnection.enabled",
        "media.peerconnection.default_iceservers",
        "media.peerconnection.ice.default_address_only",
        "media.peerconnection.ice.link_local",
        "media.peerconnection.ice.loopback",
        "media.peerconnection.ice.no_host",
        "media.peerconnection.ice.obfuscate_host_addresses",
        "media.peerconnection.ice.obfuscate_host_addresses.blocklist",
        "media.peerconnection.ice.proxy_only",
        "media.peerconnection.ice.proxy_only_if_behind_proxy",
        "media.peerconnection.ice.proxy_only_if_pbmode",
        "media.peerconnection.ice.relay_only",
        "media.peerconnection.turn.disable",
        "media.peerconnection.use_document_iceservers",
        "network.cookie.cookieBehavior",
        "network.proxy.failover_direct",
        "network.trr.mode",
        "places.history.enabled",
        "toolkit.telemetry.enabled",
        "webgl.disabled",
        "xpinstall.signatures.required",
    }
)

#: Full hardening set written to ``user.js``.
HARDENING_PREFERENCES: Mapping[str, Any] = {
    # --- Startup and session ------------------------------------------------
    "browser.startup.page": 0,
    "browser.startup.homepage": "about:blank",
    "browser.startup.homepage_override.mstone": "ignore",
    "browser.aboutwelcome.enabled": False,
    "browser.messaging-system.whatsNewPanel.enabled": False,
    "browser.newtabpage.enabled": False,
    "browser.newtabpage.activity-stream.enabled": False,
    "browser.newtabpage.activity-stream.feeds.telemetry": False,
    "browser.newtabpage.activity-stream.telemetry": False,
    "browser.newtabpage.activity-stream.feeds.snippets": False,
    "browser.newtabpage.activity-stream.showSponsored": False,
    "browser.newtabpage.activity-stream.showSponsoredTopSites": False,
    "browser.newtabpage.activity-stream.default.sites": "",
    "browser.newtabpage.activity-stream.asrouter.userprefs.cfr.addons": False,
    "browser.newtabpage.activity-stream.asrouter.userprefs.cfr.features": False,
    "browser.discovery.enabled": False,
    "browser.shell.checkDefaultBrowser": False,
    "browser.shell.didSkipDefaultBrowserCheckOnFirstRun": True,
    "browser.tabs.warnOnClose": False,
    "browser.warnOnQuit": False,
    "startup.homepage_welcome_url": "",
    "startup.homepage_welcome_url.additional": "",
    "startup.homepage_override_url": "",
    # --- History, cache and session restore ---------------------------------
    "places.history.enabled": False,
    "browser.cache.disk.enable": False,
    "browser.cache.disk_cache_ssl": False,
    "browser.cache.offline.enable": False,
    "browser.cache.memory.enable": True,
    "browser.sessionstore.enabled": False,
    "browser.sessionstore.resume_from_crash": False,
    "browser.sessionstore.max_tabs_undo": 0,
    "browser.sessionstore.max_windows_undo": 0,
    "browser.sessionstore.privacy_level": 2,
    "browser.pagethumbnails.capturing_disabled": True,
    "browser.privatebrowsing.autostart": False,
    # --- Downloads ----------------------------------------------------------
    "browser.download.useDownloadDir": False,
    "browser.download.start_downloads_in_tmp_dir": True,
    "browser.download.always_ask_before_handling_new_types": True,
    "browser.download.manager.addToRecentDocs": False,
    "browser.download.manager.showWhenStarting": False,
    "browser.helperApps.deleteTempFileOnExit": True,
    # --- Forms, passwords and autofill --------------------------------------
    "browser.formfill.enable": False,
    "extensions.formautofill.addresses.enabled": False,
    "extensions.formautofill.creditCards.enabled": False,
    "extensions.formautofill.heuristics.enabled": False,
    "signon.autofillForms": False,
    "signon.formlessCapture.enabled": False,
    "signon.generation.enabled": False,
    "signon.management.page.breach-alerts.enabled": False,
    "signon.privateBrowsingCapture.enabled": False,
    "signon.rememberSignons": False,
    "signon.rememberSignons.visibilityToggle": False,
    "signon.storeWhenAutocompleteOff": False,
    # --- Search and address bar --------------------------------------------
    "browser.search.suggest.enabled": False,
    "browser.search.update": False,
    "browser.search.geoSpecificDefaults": False,
    "browser.search.geoSpecificDefaults.url": "",
    "browser.search.geoip.url": "",
    "browser.search.region": "US",
    "browser.region.network.url": "",
    "browser.region.update.enabled": False,
    "browser.urlbar.maxRichResults": 0,
    "browser.urlbar.quicksuggest.enabled": False,
    "browser.urlbar.suggest.bookmark": False,
    "browser.urlbar.suggest.calculator": False,
    "browser.urlbar.suggest.engines": False,
    "browser.urlbar.suggest.history": False,
    "browser.urlbar.suggest.mdn": False,
    "browser.urlbar.suggest.openpage": False,
    "browser.urlbar.suggest.pocket": False,
    "browser.urlbar.suggest.quicksuggest.nonsponsored": False,
    "browser.urlbar.suggest.quicksuggest.sponsored": False,
    "browser.urlbar.suggest.recentsearches": False,
    "browser.urlbar.suggest.searches": False,
    "browser.urlbar.suggest.topsites": False,
    "browser.urlbar.suggest.trending": False,
    "browser.urlbar.suggest.weather": False,
    "browser.urlbar.suggest.wikipedia": False,
    "browser.urlbar.suggest.yelp": False,
    "browser.urlbar.trending.featureGate": False,
    "browser.urlbar.mdn.featureGate": False,
    "browser.urlbar.wikipedia.featureGate": False,
    "browser.urlbar.yelp.featureGate": False,
    "browser.urlbar.weather.featureGate": False,
    "browser.urlbar.timesOfInterest.featureGate": False,
    "browser.urlbar.clipboard.featureGate": False,
    "browser.urlbar.speculativeConnect.enabled": False,
    "browser.places.speculativeConnect.enabled": False,
    # --- Fingerprint resistance --------------------------------------------
    "privacy.resistFingerprinting": True,
    "privacy.resistFingerprinting.letterboxing": True,
    "privacy.resistFingerprinting.block_mozAddonManager": True,
    "privacy.resistFingerprinting.autoDeclineNoUserInputCanvasPrompts": True,
    "privacy.resistFingerprinting.reduceTimerPrecision": True,
    "privacy.spoof_english": 2,
    "privacy.firstparty.isolate": True,
    "privacy.firstparty.isolate.restrict_opener_access": True,
    "privacy.firstparty.isolate.use_site": True,
    "privacy.window.maxInnerWidth": 1600,
    "privacy.window.maxInnerHeight": 900,
    "javascript.use_us_english_locale": True,
    "general.useragent.locale": FIXED_LANGUAGE,
    "intl.accept_languages": "en-US, en",
    "font.language.group": "x-western",
    "font.system.whitelist": (
        "DejaVu Sans,DejaVu Serif,DejaVu Sans Mono,"
        "Liberation Sans,Liberation Serif,Liberation Mono,"
        "Noto Sans,Noto Serif,Noto Sans Mono"
    ),
    "browser.display.use_document_fonts": 0,
    "gfx.downloadable_fonts.enabled": False,
    "browser.zoom.siteSpecific": False,
    "webgl.disabled": True,
    "webgl.force-enabled": False,
    "webgl.enable-webgl2": False,
    # --- Network and DNS ----------------------------------------------------
    "network.cookie.cookieBehavior": 5,
    "network.cookie.lifetimePolicy": 2,
    "network.cookie.thirdparty.sessionOnly": True,
    "network.cookie.thirdparty.nonsecureSessionOnly": True,
    "network.cookie.sameSite.noneRequiresSecure": True,
    "network.dns.disablePrefetch": True,
    "network.dns.disablePrefetchFromHTTPS": True,
    "network.prefetch-next": False,
    "network.predictor.enabled": False,
    "network.predictor.enable-prefetch": False,
    "network.http.speculative-parallel-limit": 0,
    "network.trr.mode": 5,
    "network.proxy.socks_remote_dns": True,
    "network.proxy.failover_direct": False,
    "network.proxy.allow_hijacking_localhost": False,
    "network.http.referer.XOriginPolicy": 2,
    "network.http.referer.XOriginTrimmingPolicy": 2,
    "network.http.referer.trimmingPolicy": 2,
    "network.http.sendSecureXSiteReferrer": False,
    "network.IDN_show_punycode": True,
    "network.websocket.allowInsecureFromHTTPS": False,
    # --- WebRTC, media and devices -----------------------------------------
    # WebRTC is disabled outright.  The remaining ICE/mDNS/media-device prefs
    # are defence in depth: they stay locked even if an extension re-enables
    # peer connections later.  These are best-effort Firefox prefs, not a
    # replacement for the leak-test runbook.
    "media.peerconnection.enabled": False,
    "media.peerconnection.default_iceservers": "[]",
    "media.peerconnection.ice.default_address_only": True,
    "media.peerconnection.ice.link_local": False,
    "media.peerconnection.ice.loopback": False,
    "media.peerconnection.ice.no_host": True,
    "media.peerconnection.ice.obfuscate_host_addresses": True,
    "media.peerconnection.ice.obfuscate_host_addresses.blocklist": "",
    "media.peerconnection.ice.proxy_only": True,
    "media.peerconnection.ice.proxy_only_if_behind_proxy": True,
    "media.peerconnection.ice.proxy_only_if_pbmode": True,
    "media.peerconnection.ice.relay_only": True,
    "media.peerconnection.turn.disable": True,
    "media.peerconnection.use_document_iceservers": False,
    "media.navigator.enabled": False,
    "media.navigator.mozgetusermedia.enabled": False,
    "media.autoplay.default": 5,
    "media.autoplay.blocking_policy": 2,
    "media.eme.enabled": False,
    "media.gmp-widevinecdm.enabled": False,
    "media.gmp-manager.updateEnabled": False,
    "media.gmp-provider.enabled": False,
    "dom.push.enabled": False,
    "dom.push.connection.enabled": False,
    "dom.push.serverURL": "",
    "dom.battery.enabled": False,
    "dom.gamepad.enabled": False,
    "dom.vibrator.enabled": False,
    "dom.webshare.enabled": False,
    "dom.storage_access.enabled": False,
    "dom.storage_access.auto_grants": False,
    "dom.webaudio.enabled": False,
    "dom.enable_performance": False,
    "dom.enable_resource_timing": False,
    "beacon.enabled": False,
    "device.sensors.enabled": False,
    "device.sensors.motion.enabled": False,
    "device.sensors.orientation.enabled": False,
    "device.sensors.proximity.enabled": False,
    "device.sensors.ambientLight.enabled": False,
    "geo.enabled": False,
    "geo.provider.network.url": "",
    "geo.provider.use_gpsd": False,
    "geo.provider.use_geoclue": False,
    "permissions.default.geo": 2,
    "permissions.default.desktop-notification": 2,
    "permissions.default.camera": 2,
    "permissions.default.microphone": 2,
    "permissions.default.xr": 2,
    "permissions.default.shortcuts": 2,
    "permissions.manager.defaultsUrl": "",
    # --- Tracking protection and privacy -----------------------------------
    "browser.contentblocking.category": "strict",
    "privacy.trackingprotection.enabled": True,
    "privacy.trackingprotection.pbmode.enabled": True,
    "privacy.trackingprotection.socialtracking.enabled": True,
    "privacy.trackingprotection.cryptomining.enabled": True,
    "privacy.trackingprotection.fingerprinting.enabled": True,
    "privacy.donottrackheader.enabled": True,
    "privacy.globalprivacycontrol.enabled": True,
    "privacy.query_stripping.enabled": True,
    "privacy.query_stripping.enabled.pbmode": True,
    # --- Safe browsing, telemetry and updates ------------------------------
    "browser.safebrowsing.malware.enabled": False,
    "browser.safebrowsing.phishing.enabled": False,
    "browser.safebrowsing.downloads.enabled": False,
    "browser.safebrowsing.downloads.remote.enabled": False,
    "browser.safebrowsing.downloads.remote.url": "",
    "browser.safebrowsing.blockedURIs.enabled": False,
    "browser.safebrowsing.downloads.remote.block_potentially_unwanted": False,
    "browser.safebrowsing.downloads.remote.block_uncommon": False,
    "app.shield.optoutstudies.enabled": False,
    "app.normandy.enabled": False,
    "app.normandy.api_url": "",
    "app.update.auto": False,
    "app.update.enabled": False,
    "app.update.background.scheduling.enabled": False,
    "app.update.service.enabled": False,
    "extensions.update.enabled": False,
    "extensions.update.autoUpdateDefault": False,
    "extensions.systemAddon.update.enabled": False,
    "extensions.systemAddon.update.url": "",
    "extensions.getAddons.cache.enabled": False,
    "extensions.getAddons.showPane": False,
    "extensions.webservice.discoverURL": "",
    "extensions.pocket.enabled": False,
    "extensions.screenshots.disabled": True,
    "extensions.ml.enabled": False,
    "extensions.autoDisableScopes": 0,
    "extensions.enabledScopes": 15,
    "xpinstall.signatures.required": True,
    "extensions.langpacks.signatures.required": True,
    "toolkit.telemetry.enabled": False,
    "toolkit.telemetry.unified": False,
    "toolkit.telemetry.archive.enabled": False,
    "toolkit.telemetry.server": "",
    "toolkit.telemetry.newProfilePing.enabled": False,
    "toolkit.telemetry.shutdownPingSender.enabled": False,
    "toolkit.telemetry.updatePing.enabled": False,
    "toolkit.telemetry.bhrPing.enabled": False,
    "toolkit.telemetry.firstShutdownPing.enabled": False,
    "toolkit.telemetry.reportingpolicy.firstRun": False,
    "datareporting.healthreport.uploadEnabled": False,
    "datareporting.policy.dataSubmissionEnabled": False,
    "datareporting.policy.dataSubmissionPolicyBypassNotification": True,
    "browser.ping-centre.telemetry": False,
    "browser.crashReports.unsubmittedCheck.enabled": False,
    "browser.crashReports.unsubmittedCheck.autoSubmit2": False,
    "browser.tabs.crashReporting.sendReport": False,
    "browser.tabs.crashReporting.includeURL": False,
    "breakpad.reportURL": "",
    # --- Chrome and UI noise ------------------------------------------------
    "browser.chrome.site_icons": False,
    "browser.chrome.favicons": False,
    "browser.uitour.enabled": False,
    "browser.uitour.url": "",
    "browser.tabs.loadInBackground": True,
    "devtools.enabled": False,
    "pdfjs.enableScripting": False,
    "pdfjs.enableXfa": False,
    "security.OCSP.enabled": 0,
    "security.OCSP.require": False,
    "security.tls.enable_0rtt_data": False,
    "security.ssl.require_safe_negotiation": True,
    "security.fileuri.strict_origin_policy": True,
    "fission.autostart": True,
}

#: Preferences that are also written into the policy file with
#: ``"Status": "locked"`` so that the UI cannot change them.
POLICY_LOCKED_PREFERENCES: tuple[str, ...] = (
    "app.update.auto",
    "app.update.enabled",
    "browser.cache.disk.enable",
    "browser.cache.offline.enable",
    "browser.formfill.enable",
    "browser.sessionstore.enabled",
    "browser.sessionstore.resume_from_crash",
    "datareporting.healthreport.uploadEnabled",
    "datareporting.policy.dataSubmissionEnabled",
    "extensions.update.enabled",
    "extensions.update.autoUpdateDefault",
    "geo.enabled",
    "media.navigator.enabled",
    "media.navigator.mozgetusermedia.enabled",
    "media.peerconnection.enabled",
    "media.peerconnection.default_iceservers",
    "media.peerconnection.ice.default_address_only",
    "media.peerconnection.ice.link_local",
    "media.peerconnection.ice.loopback",
    "media.peerconnection.ice.no_host",
    "media.peerconnection.ice.obfuscate_host_addresses",
    "media.peerconnection.ice.obfuscate_host_addresses.blocklist",
    "media.peerconnection.ice.proxy_only",
    "media.peerconnection.ice.proxy_only_if_behind_proxy",
    "media.peerconnection.ice.proxy_only_if_pbmode",
    "media.peerconnection.ice.relay_only",
    "media.peerconnection.turn.disable",
    "media.peerconnection.use_document_iceservers",
    "network.cookie.cookieBehavior",
    "network.proxy.failover_direct",
    "network.proxy.socks_remote_dns",
    "network.trr.mode",
    "places.history.enabled",
    "privacy.firstparty.isolate",
    "privacy.spoof_english",
    "toolkit.telemetry.enabled",
    "webgl.disabled",
    "xpinstall.signatures.required",
)


def merged_preferences(profile: ExtensionProfile) -> dict[str, Any]:
    """Return the hardening set plus profile-specific preferences.

    A profile may add extension compatibility preferences, but it may not
    override the load-bearing ones.  A bad profile is a configuration error,
    not a silent weakening of the sandbox.
    """

    merged: dict[str, Any] = dict(HARDENING_PREFERENCES)
    for key, value in profile.preferences.items():
        if key in LOCKED_PREFERENCES and merged.get(key) != value:
            raise ConfigError(
                f"profile {profile.slug!r} tries to override locked preference {key!r}"
            )
        merged[key] = value
    return merged


def build_user_js(profile: ExtensionProfile) -> str:
    merged = merged_preferences(profile)
    lines = [
        "// privacyFox ephemeral profile. Do not edit; regenerated per session.",
    ]
    for key in sorted(merged):
        lines.append(f"user_pref({json.dumps(key)}, {json.dumps(merged[key])});")
    return "\n".join(lines) + "\n"


def write_user_js(path: Path, profile: ExtensionProfile) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(build_user_js(profile), encoding="utf-8")


def build_policies(
    profile: ExtensionProfile,
    *,
    vpn_xpi_url: str,
    verifier_xpi_url: str | None,
    verifier_addon_id: str = VERIFIER_ADDON_ID,
    inspector_xpi_url: str | None = None,
    inspector_addon_id: str = INSPECTOR_ADDON_ID,
    ublock_xpi_url: str | None = None,
    ublock_addon_id: str = UBLOCK_ADDON_ID,
) -> dict[str, Any]:
    """Return the complete ``policies.json`` payload for one session."""

    preferences: dict[str, Any] = {}
    for key in POLICY_LOCKED_PREFERENCES:
        if key in HARDENING_PREFERENCES:
            preferences[key] = {
                "Value": HARDENING_PREFERENCES[key],
                "Status": "locked",
            }

    extension_settings: dict[str, Any] = {
        "*": {"installation_mode": "blocked"},
        profile.addon_id: {
            "installation_mode": "force_installed",
            "install_url": vpn_xpi_url,
            "updates_disabled": True,
            "private_browsing": True,
        },
    }
    if verifier_xpi_url:
        extension_settings[verifier_addon_id] = {
            "installation_mode": "force_installed",
            "install_url": verifier_xpi_url,
            "updates_disabled": True,
            "private_browsing": True,
        }
    if inspector_xpi_url:
        extension_settings[inspector_addon_id] = {
            "installation_mode": "force_installed",
            "install_url": inspector_xpi_url,
            "updates_disabled": True,
            "private_browsing": True,
        }
    if ublock_xpi_url:
        extension_settings[ublock_addon_id] = {
            "installation_mode": "force_installed",
            "install_url": ublock_xpi_url,
            "updates_disabled": True,
            "private_browsing": True,
        }

    payload: dict[str, Any] = {
        "DisableTelemetry": True,
        "DisableFirefoxStudies": True,
        "DisablePocket": True,
        "DisableFeedbackCommands": True,
        "DisableFormHistory": True,
        "DisablePasswordReveal": True,
        "DisableSetDesktopBackground": True,
        "DisableDeveloperTools": True,
        "DisableSafeMode": True,
        "DisableProfileImport": True,
        "DisableProfileRefresh": True,
        "DisableAppUpdate": True,
        "DisableSystemAddonUpdate": True,
        "DisableDefaultBrowserAgent": True,
        "DontCheckDefaultBrowser": True,
        "OfferToSaveLogins": False,
        "PasswordManagerEnabled": False,
        "AutofillAddressEnabled": False,
        "AutofillCreditCardEnabled": False,
        "SearchSuggestEnabled": False,
        "NetworkPrediction": False,
        "CaptivePortal": False,
        "DNSOverHTTPS": {"Enabled": False, "Locked": True},
        "Cookies": {
            "Behavior": "reject-tracker-and-partition-foreign",
            "BehaviorPrivateBrowsing": "reject-tracker-and-partition-foreign",
            "Locked": True,
        },
        "SanitizeOnShutdown": {
            "Cache": True,
            "Cookies": True,
            "Downloads": True,
            "FormData": True,
            "History": True,
            "Sessions": True,
            "SiteSettings": True,
            "OfflineApps": True,
            "Locked": True,
        },
        "EnableTrackingProtection": {
            "Value": True,
            "Locked": True,
            "Cryptomining": True,
            "Fingerprinting": True,
            "EmailTracking": True,
        },
        "FirefoxHome": {
            "Search": False,
            "TopSites": False,
            "SponsoredTopSites": False,
            "Highlights": False,
            "Pocket": False,
            "SponsoredPocket": False,
            "Snippets": False,
            "Locked": True,
        },
        "UserMessaging": {
            "WhatsNew": False,
            "ExtensionRecommendations": False,
            "FeatureRecommendations": False,
            "UrlbarInterventions": False,
            "SkipOnboarding": True,
            "MoreFromMozilla": False,
            "Locked": True,
        },
        "Homepage": {
            "URL": "about:blank",
            "StartPage": "none",
            "Locked": True,
        },
        "NewTabPage": {"Enabled": False, "Locked": True},
        "OverrideFirstRunPage": "",
        "OverridePostUpdatePage": "",
        "NoDefaultBookmarks": True,
        "Preferences": preferences,
        "ExtensionSettings": extension_settings,
    }
    if profile.managed_storage is not None:
        payload["3rdparty"] = {profile.addon_id: dict(profile.managed_storage)}
    return {"policies": payload}


def write_policies(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
