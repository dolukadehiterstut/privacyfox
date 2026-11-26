"""Graphical entry point.

The window is a thin shell around :class:`privacyfox.gui.bridge.HelperBridge`.
All privileged work happens in the helper; the GUI only chooses a profile and
renders state.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from PyQt6.QtGui import QIcon
from PyQt6.QtWidgets import QApplication

from privacyfox import VERSION
from privacyfox import logging as pf_logging
from privacyfox.config import ProfileCatalog, Settings
from privacyfox.gui import theme
from privacyfox.gui.bridge import HelperBridge
from privacyfox.gui.main_window import MainWindow, _logo_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="privacyfox-gui")
    parser.add_argument(
        "--no-pkexec",
        action="store_true",
        help="start the helper directly (development only; requires root)",
    )
    parser.add_argument(
        "--python-helper",
        action="store_true",
        help="run the helper as a Python module instead of the installed script",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args, qt_args = parser.parse_known_args(arguments)

    pf_logging.install()
    settings = Settings.from_environment()
    catalog = ProfileCatalog.load(settings.profile_dirs)

    app = QApplication([sys.argv[0] if sys.argv else "privacyfox", *qt_args])
    app.setApplicationName("privacyFox")
    app.setApplicationDisplayName("privacyFox")
    app.setApplicationVersion(VERSION)
    app.setDesktopFileName("io.github.privacyfox")
    app.setStyle("Fusion")
    app.setStyleSheet(theme.stylesheet())

    logo = _logo_path()
    if logo is not None:
        app.setWindowIcon(QIcon(str(logo)))

    bridge = HelperBridge(
        settings,
        use_pkexec=not args.no_pkexec,
        python_module=args.python_helper,
    )
    window = MainWindow(
        settings,
        bridge,
        catalog,
        require_verification=settings.require_verification,
    )
    window.show()
    try:
        return int(app.exec())
    finally:
        bridge.shutdown()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
