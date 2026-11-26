"""Extension archive inspection and verification.

Firefox installs the VPN and verifier extensions from ``file://`` URLs, so
privacyFox is responsible for making sure the archive is the one the profile
pinned.  The helper verifies the SHA-256 digest and the add-on id before the
file is copied into the session tmpfs.  Firefox still performs its own
signature check; privacyFox additionally refuses unsigned archives so a
release build fails closed instead of silently installing something that
release Firefox would reject anyway.
"""

from __future__ import annotations

import json
import logging
import shutil
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from privacyfox.errors import ExtensionError, ExtensionHashMismatchError
from privacyfox.util import sha256_file

_LOG = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class XpiInfo:
    path: Path
    addon_id: str
    name: str
    version: str
    manifest_version: int
    signed: bool
    manifest: dict[str, Any]


def _manifest_addon_id(manifest: dict[str, Any]) -> str | None:
    gecko = (
        manifest.get("browser_specific_settings", {}).get("gecko")
        or manifest.get("applications", {}).get("gecko")
        or {}
    )
    addon_id = gecko.get("id")
    return addon_id if isinstance(addon_id, str) and addon_id else None


def _is_signed(names: set[str]) -> bool:
    for name in names:
        if not name.startswith("META-INF/"):
            continue
        if name.endswith((".rsa", ".sig", ".ecdsa")):
            return True
    return False


def inspect_xpi(path: Path) -> XpiInfo:
    if not path.is_file():
        raise ExtensionError(f"extension archive not found: {path}")
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            if "manifest.json" not in names:
                raise ExtensionError(f"{path}: archive has no manifest.json")
            raw = archive.read("manifest.json")
    except zipfile.BadZipFile as exc:
        raise ExtensionError(f"{path}: not a valid XPI archive: {exc}") from exc
    except OSError as exc:
        raise ExtensionError(f"{path}: cannot read archive: {exc}") from exc

    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExtensionError(f"{path}: invalid manifest.json: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ExtensionError(f"{path}: manifest.json must be an object")

    addon_id = _manifest_addon_id(manifest)
    if not addon_id:
        raise ExtensionError(f"{path}: manifest has no gecko add-on id")

    version = manifest.get("version")
    if not isinstance(version, str) or not version:
        raise ExtensionError(f"{path}: manifest has no version")

    manifest_version = manifest.get("manifest_version")
    if manifest_version not in (2, 3):
        raise ExtensionError(f"{path}: unsupported manifest_version {manifest_version!r}")

    name = manifest.get("name")
    if not isinstance(name, str):
        name = addon_id

    return XpiInfo(
        path=path,
        addon_id=addon_id,
        name=name,
        version=version,
        manifest_version=manifest_version,
        signed=_is_signed(names),
        manifest=manifest,
    )


def verify_xpi(
    path: Path,
    *,
    expected_sha256: str | None = None,
    expected_addon_id: str | None = None,
    require_signature: bool = True,
) -> XpiInfo:
    if expected_sha256:
        actual = sha256_file(path)
        if actual.lower() != expected_sha256.lower():
            raise ExtensionHashMismatchError(
                f"{path}: SHA-256 mismatch (expected {expected_sha256}, got {actual})"
            )
    info = inspect_xpi(path)
    if expected_addon_id and info.addon_id != expected_addon_id:
        raise ExtensionError(
            f"{path}: add-on id mismatch (expected {expected_addon_id}, got {info.addon_id})"
        )
    if require_signature and not info.signed:
        raise ExtensionError(
            f"{path}: archive is not signed; release Firefox will refuse it and "
            "privacyFox does not disable signature checks"
        )
    return info


def copy_verified_xpi(
    source: Path,
    destination: Path,
    *,
    expected_sha256: str | None,
    expected_addon_id: str | None,
    require_signature: bool = True,
) -> XpiInfo:
    info = verify_xpi(
        source,
        expected_sha256=expected_sha256,
        expected_addon_id=expected_addon_id,
        require_signature=require_signature,
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copyfile(source, destination)
        destination.chmod(0o644)
    except OSError as exc:
        raise ExtensionError(f"cannot copy {source} to {destination}: {exc}") from exc
    copied = sha256_file(destination)
    if expected_sha256 and copied.lower() != expected_sha256.lower():
        raise ExtensionHashMismatchError(
            f"{destination}: copy is corrupt (expected {expected_sha256}, got {copied})"
        )
    return info


def describe(info: XpiInfo) -> str:
    signature = "signed" if info.signed else "UNSIGNED"
    return f"{info.name} {info.version} ({info.addon_id}, {signature})"
