from __future__ import annotations

from dataclasses import dataclass

from privacyfox.config import Settings


@dataclass(frozen=True, slots=True)
class WindowsBackend:
    """Windows 11 backend (WIP).

    Security-critical network enforcement is implemented by the native Windows
    service + WFP. This adapter must not claim protection until the service has
    installed and verified policy.
    """

    settings: Settings

    def name(self) -> str:
        return "windows"
