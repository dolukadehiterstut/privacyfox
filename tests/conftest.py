from __future__ import annotations

from pathlib import Path

import pytest

from helpers import FakeRunner, make_profile, make_xpi
from privacyfox.models import ExtensionProfile


@pytest.fixture
def fake_runner() -> FakeRunner:
    return FakeRunner()


@pytest.fixture
def sample_xpi(tmp_path: Path) -> Path:
    return make_xpi(tmp_path / "sample.xpi")


@pytest.fixture
def sample_profile(tmp_path: Path, sample_xpi: Path) -> ExtensionProfile:
    return make_profile(tmp_path, xpi=sample_xpi)
