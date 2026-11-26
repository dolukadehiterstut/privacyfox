from __future__ import annotations

from pathlib import Path

import pytest

from helpers import make_xpi
from privacyfox.errors import ExtensionError, ExtensionHashMismatchError
from privacyfox.extensions.loader import (
    copy_verified_xpi,
    inspect_xpi,
    verify_xpi,
)
from privacyfox.util import sha256_file


def test_inspect_xpi_reads_manifest(tmp_path: Path) -> None:
    path = make_xpi(tmp_path / "signed.xpi", addon_id="vpn@example.invalid")
    info = inspect_xpi(path)
    assert info.addon_id == "vpn@example.invalid"
    assert info.version == "1.0.0"
    assert info.manifest_version == 2
    assert info.signed is True


def test_inspect_xpi_detects_unsigned_archive(tmp_path: Path) -> None:
    path = make_xpi(tmp_path / "unsigned.xpi", signed=False)
    info = inspect_xpi(path)
    assert info.signed is False


def test_verify_xpi_checks_digest_and_id(tmp_path: Path) -> None:
    path = make_xpi(tmp_path / "signed.xpi", addon_id="vpn@example.invalid")
    info = verify_xpi(
        path,
        expected_sha256=sha256_file(path),
        expected_addon_id="vpn@example.invalid",
    )
    assert info.addon_id == "vpn@example.invalid"


def test_verify_xpi_rejects_wrong_digest(tmp_path: Path) -> None:
    path = make_xpi(tmp_path / "signed.xpi")
    with pytest.raises(ExtensionHashMismatchError):
        verify_xpi(path, expected_sha256="0" * 64)


def test_verify_xpi_rejects_wrong_id(tmp_path: Path) -> None:
    path = make_xpi(tmp_path / "signed.xpi", addon_id="vpn@example.invalid")
    with pytest.raises(ExtensionError, match="add-on id mismatch"):
        verify_xpi(path, expected_addon_id="other@example.invalid")


def test_verify_xpi_rejects_unsigned_by_default(tmp_path: Path) -> None:
    path = make_xpi(tmp_path / "unsigned.xpi", signed=False)
    with pytest.raises(ExtensionError, match="not signed"):
        verify_xpi(path)


def test_verify_xpi_allows_unsigned_for_development(tmp_path: Path) -> None:
    path = make_xpi(tmp_path / "unsigned.xpi", signed=False)
    info = verify_xpi(path, require_signature=False)
    assert info.signed is False


def test_copy_verified_xpi(tmp_path: Path) -> None:
    source = make_xpi(tmp_path / "source.xpi", addon_id="vpn@example.invalid")
    destination = tmp_path / "session" / "vpn.xpi"
    info = copy_verified_xpi(
        source,
        destination,
        expected_sha256=sha256_file(source),
        expected_addon_id="vpn@example.invalid",
    )
    assert destination.is_file()
    assert info.addon_id == "vpn@example.invalid"
    assert sha256_file(destination) == sha256_file(source)


def test_missing_xpi_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ExtensionError, match="not found"):
        inspect_xpi(tmp_path / "missing.xpi")
