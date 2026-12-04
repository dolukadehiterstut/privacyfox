from __future__ import annotations

from dataclasses import dataclass

from privacyfox.config import Settings


@dataclass(frozen=True, slots=True)
class LinuxBackend:
    """Adapter marker for the existing Linux implementation."""

    settings: Settings

    def name(self) -> str:
        return "linux"
