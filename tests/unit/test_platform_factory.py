from __future__ import annotations

from privacyfox.config import Settings
from privacyfox.platforms.factory import get_backend


def test_get_backend_returns_platform_backend() -> None:
    settings = Settings.from_environment({"PRIVACYFOX_FIREFOX": "/usr/bin/firefox"})
    backend = get_backend(settings)
    assert backend.name() in {"linux", "windows"}
