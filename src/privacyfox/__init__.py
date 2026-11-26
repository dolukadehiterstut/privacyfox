"""privacyFox: a privacy-focused Firefox launcher with a fail-closed kill switch.

The package is split into small, auditable modules:

``privacyfox.constants``
    Fixed names, paths and network parameters.
``privacyfox.errors``
    Exception hierarchy used across the project.
``privacyfox.models``
    Immutable data structures shared by the CLI, GUI and helper.
``privacyfox.config``
    Loading and validation of extension profiles.
``privacyfox.core``
    Namespace, nftables, DNS and session orchestration.
``privacyfox.helper``
    The privileged helper and its unprivileged client.
``privacyfox.gui``
    The PyQt6 user interface.
"""

from __future__ import annotations

from privacyfox.constants import VERSION

__all__ = ["VERSION", "__version__"]

__version__ = VERSION
