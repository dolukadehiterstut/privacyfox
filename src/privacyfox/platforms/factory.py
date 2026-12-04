from __future__ import annotations

from privacyfox.config import Settings
from privacyfox.errors import ConfigError
from privacyfox.platforms import current_platform
from privacyfox.platforms.linux.backend import LinuxBackend
from privacyfox.platforms.windows.backend import WindowsBackend


def get_backend(settings: Settings) -> LinuxBackend | WindowsBackend:
    platform = current_platform()
    if platform.name == "linux":
        return LinuxBackend(settings=settings)
    if platform.name == "windows":
        return WindowsBackend(settings=settings)
    raise ConfigError(platform.reason or f"Unsupported platform: {platform.name}")
