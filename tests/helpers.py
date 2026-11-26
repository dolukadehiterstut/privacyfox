from __future__ import annotations

import json
import zipfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from privacyfox.core.command import CommandResult
from privacyfox.errors import CommandError
from privacyfox.models import Endpoint, ExtensionProfile
from privacyfox.util import sha256_file


@dataclass
class FakeRunner:
    responses: dict[tuple[str, ...], CommandResult] = field(default_factory=dict)
    commands: list[tuple[str, ...]] = field(default_factory=list)
    inputs: list[str | None] = field(default_factory=list)

    def run(
        self,
        argv: Sequence[str],
        *,
        check: bool = True,
        input_text: str | None = None,
        timeout: float | None = None,
    ) -> CommandResult:
        command = tuple(argv)
        self.commands.append(command)
        self.inputs.append(input_text)
        result = self.responses.get(
            command,
            CommandResult(argv=command, returncode=0, stdout="", stderr=""),
        )
        if check and not result.ok:
            raise CommandError(command, result.returncode, result.stderr)
        return result

    def find(self, *prefix: str) -> list[tuple[str, ...]]:
        return [command for command in self.commands if command[: len(prefix)] == prefix]

    def rulesets(self) -> list[str]:
        return [text for text in self.inputs if text]


def ok(stdout: str = "") -> CommandResult:
    return CommandResult(argv=(), returncode=0, stdout=stdout, stderr="")


def fail(stderr: str = "boom", code: int = 1) -> CommandResult:
    return CommandResult(argv=(), returncode=code, stdout="", stderr=stderr)


def make_xpi(
    path: Path,
    *,
    addon_id: str = "test@example.invalid",
    version: str = "1.0.0",
    signed: bool = True,
    extra_manifest: Mapping[str, Any] | None = None,
) -> Path:
    manifest: dict[str, Any] = {
        "manifest_version": 2,
        "name": "Test extension",
        "version": version,
        "browser_specific_settings": {"gecko": {"id": addon_id}},
    }
    if extra_manifest:
        manifest.update(extra_manifest)
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("manifest.json", json.dumps(manifest))
        if signed:
            archive.writestr("META-INF/mozilla.rsa", b"not-a-real-signature")
            archive.writestr("META-INF/manifest.mf", b"Manifest-Version: 1.0\n")
    return path


def make_profile(
    tmp_path: Path,
    *,
    slug: str = "test",
    xpi: Path | None = None,
    addon_id: str = "test@example.invalid",
    endpoints: tuple[Endpoint, ...] | None = None,
    preferences: Mapping[str, Any] | None = None,
    managed_storage: Mapping[str, Any] | None = None,
) -> ExtensionProfile:
    archive = xpi or make_xpi(tmp_path / f"{slug}.xpi", addon_id=addon_id)
    return ExtensionProfile(
        slug=slug,
        name="Test VPN",
        addon_id=addon_id,
        description="A test profile",
        homepage="https://example.invalid/",
        xpi=archive,
        xpi_sha256=sha256_file(archive),
        requires_account=False,
        auto_start=True,
        endpoints=endpoints
        or (Endpoint("proxy.example.invalid", ("203.0.113.10",), (443,)),),
        preferences=dict(preferences or {}),
        managed_storage=managed_storage,
        notes="",
        source=tmp_path / f"{slug}.yaml",
    )
