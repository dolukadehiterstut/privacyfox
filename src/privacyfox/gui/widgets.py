"""Reusable widgets for the privacyFox window."""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from privacyfox.gui import theme
from privacyfox.models import Tone


class Card(QFrame):
    """A rounded panel with an optional title."""

    def __init__(self, title: str | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(14, 12, 14, 12)
        self._layout.setSpacing(8)
        if title is not None:
            label = QLabel(title.upper(), self)
            label.setObjectName("CardTitle")
            self._layout.addWidget(label)

    def add(self, widget: QWidget) -> None:
        self._layout.addWidget(widget)

    def add_layout(self, layout: object) -> None:
        self._layout.addLayout(layout)  # type: ignore[arg-type]


class StatusPill(QFrame):
    """A coloured pill showing the session state."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 8, 16, 8)
        layout.setSpacing(9)

        self._dot = QLabel("●", self)
        self._dot.setStyleSheet(f"color: {theme.TONE_COLORS[Tone.NEUTRAL]}; font-size: 13px;")
        self._text = QLabel("Idle", self)
        self._text.setStyleSheet(f"color: {theme.TEXT}; font-weight: 600;")
        layout.addWidget(self._dot)
        layout.addWidget(self._text)
        self.set_status("Idle", Tone.NEUTRAL)

    def set_status(self, text: str, tone: Tone) -> None:
        color = theme.TONE_COLORS[tone]
        self._text.setText(text)
        self._dot.setStyleSheet(f"color: {color}; font-size: 13px;")
        self.setStyleSheet(
            f"QFrame {{ background-color: {theme.TONE_BACKGROUNDS[tone]};"
            f" border: 1px solid {color}; border-radius: 16px; }}"
        )


class Field(QWidget):
    """A small label above a prominent value."""

    def __init__(
        self, label: str, value: str = "—", parent: QWidget | None = None, *, secret: bool = False
    ) -> None:
        super().__init__(parent)  # type: ignore[arg-type]  # PyQt6 stub quirk
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        self._label = QLabel(label.upper(), self)
        self._label.setObjectName("FieldLabel")
        layout.addWidget(self._label)

        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        self._value = QLabel(value, self)
        self._value.setObjectName("FieldValue")
        self._value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        row.addWidget(self._value, 1)

        self._secret = secret
        self._revealed = False
        self._real_value = value
        self._mono = False
        self._toggle: QPushButton | None = None
        if secret:
            toggle = QPushButton("👁", self)
            toggle.setFlat(True)
            toggle.setCursor(Qt.CursorShape.PointingHandCursor)
            toggle.setFixedSize(28, 24)
            toggle.setToolTip("Show/Hide")
            toggle.setStyleSheet(
                f"QPushButton {{ color: {theme.TEXT_MUTED}; border: 1px solid {theme.BORDER}; border-radius: 6px; font-size: 13px; }}"
                f"QPushButton:hover {{ color: {theme.TEXT}; border-color: {theme.ACCENT}; }}"
            )
            toggle.clicked.connect(self._toggle_secret)
            row.addWidget(toggle, 0, Qt.AlignmentFlag.AlignRight)
            self._toggle = toggle
        layout.addLayout(row)

    def _toggle_secret(self) -> None:
        self._revealed = not self._revealed
        if self._toggle is not None:
            self._toggle.setText("🙈" if self._revealed else "👁")
        self._render_value()

    def _render_value(self) -> None:
        shown = self._real_value or "—"
        if self._secret and not self._revealed and self._real_value and self._real_value != "—":
            shown = "••••••••••"
        self._value.setText(shown)
        self._value.setObjectName("Mono" if self._mono else "FieldValue")
        style = self._value.style()
        if style is not None:
            style.unpolish(self._value)
            style.polish(self._value)

    def set_value(self, value: str, *, mono: bool = False) -> None:
        self._real_value = value or "—"
        self._mono = mono
        self._render_value()


class LogView(QPlainTextEdit):
    """A bounded, read-only diagnostics pane."""

    MAX_LINES = 400

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setReadOnly(True)
        self.setMaximumBlockCount(self.MAX_LINES)
        self.setPlaceholderText("Session diagnostics appear here. Nothing is written to disk.")

    def append_line(self, text: str) -> None:
        self.appendPlainText(text)
        bar = self.verticalScrollBar()
        if bar is not None:
            bar.setValue(bar.maximum())


class ProfileRow(QWidget):
    """The contents of one profile list entry."""

    def __init__(self, name: str, description: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)  # type: ignore[arg-type]  # PyQt6 stub quirk
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(3)
        title = QLabel(name, self)
        title.setStyleSheet(f"color: {theme.TEXT}; font-weight: 600; font-size: 13px;")
        subtitle = QLabel(description or "No description", self)
        subtitle.setStyleSheet(f"color: {theme.TEXT_MUTED}; font-size: 11px;")
        subtitle.setWordWrap(False)
        layout.addWidget(title)
        layout.addWidget(subtitle)
