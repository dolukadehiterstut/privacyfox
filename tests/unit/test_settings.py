from __future__ import annotations

import pytest

from privacyfox.config import Settings
from privacyfox.errors import ConfigError

_BASE_ENV = {"PRIVACYFOX_FIREFOX": "/usr/bin/firefox"}


def test_sandbox_defaults_to_bwrap() -> None:
    settings = Settings.from_environment(_BASE_ENV)
    assert settings.sandbox == "bwrap"


def test_sandbox_can_be_disabled_explicitly() -> None:
    settings = Settings.from_environment({**_BASE_ENV, "PRIVACYFOX_SANDBOX": "none"})
    assert settings.sandbox == "none"


@pytest.mark.parametrize("value", ["", "BWRAP2", "firejail"])
def test_invalid_sandbox_mode_fails_closed(value: str) -> None:
    with pytest.raises(ConfigError, match="PRIVACYFOX_SANDBOX"):
        Settings.from_environment({**_BASE_ENV, "PRIVACYFOX_SANDBOX": value})
