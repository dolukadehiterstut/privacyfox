"""Visual design for the privacyFox GUI.

A single dark palette is used for every session.  The project deliberately
does not randomise colours or sizes: the window should look identical on
every run, and the status colour is the only thing that carries meaning.
"""

from __future__ import annotations

from privacyfox.models import Tone

BACKGROUND = "#0e1116"
SURFACE = "#161a22"
SURFACE_RAISED = "#1d222c"
BORDER = "#2a3140"
TEXT = "#e7eaf0"
TEXT_MUTED = "#8b94a7"
TEXT_FAINT = "#5c6577"
ACCENT = "#5b9cff"
ACCENT_HOVER = "#74adff"
ACCENT_PRESSED = "#4586e6"

TONE_COLORS: dict[Tone, str] = {
    Tone.NEUTRAL: "#8b94a7",
    Tone.WARNING: "#e0a13a",
    Tone.DANGER: "#e2595e",
    Tone.SUCCESS: "#35c07a",
}

TONE_BACKGROUNDS: dict[Tone, str] = {
    Tone.NEUTRAL: "rgba(139, 148, 167, 0.14)",
    Tone.WARNING: "rgba(224, 161, 58, 0.14)",
    Tone.DANGER: "rgba(226, 89, 94, 0.14)",
    Tone.SUCCESS: "rgba(53, 192, 122, 0.14)",
}


def stylesheet() -> str:
    return f"""
    QWidget {{
        background-color: {BACKGROUND};
        color: {TEXT};
        font-family: "Inter", "Noto Sans", "DejaVu Sans", sans-serif;
        font-size: 13px;
    }}

    QMainWindow, QDialog {{
        background-color: {BACKGROUND};
    }}

    #Header {{
        background-color: {SURFACE};
        border-bottom: 1px solid {BORDER};
    }}

    #Title {{
        font-size: 20px;
        font-weight: 600;
        color: {TEXT};
    }}

    #Subtitle {{
        color: {TEXT_MUTED};
        font-size: 12px;
    }}

    #Card {{
        background-color: {SURFACE};
        border: 1px solid {BORDER};
        border-radius: 12px;
    }}

    #CardTitle {{
        font-size: 12px;
        font-weight: 600;
        color: {TEXT_MUTED};
        text-transform: uppercase;
    }}

    #Mono {{
        font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
        font-size: 12px;
        color: {TEXT};
    }}

    QLabel#FieldValue {{
        font-size: 15px;
        font-weight: 600;
        color: {TEXT};
    }}

    QLabel#FieldLabel {{
        color: {TEXT_FAINT};
        font-size: 11px;
    }}

    QPushButton {{
        background-color: {SURFACE_RAISED};
        border: 1px solid {BORDER};
        border-radius: 8px;
        padding: 9px 16px;
        color: {TEXT};
        font-weight: 500;
    }}

    QPushButton:hover {{
        border-color: {ACCENT};
    }}

    QPushButton:disabled {{
        color: {TEXT_FAINT};
        border-color: {BORDER};
        background-color: {SURFACE};
    }}

    QPushButton#Primary {{
        background-color: {ACCENT};
        border: 1px solid {ACCENT};
        color: #0b0e13;
        font-weight: 700;
    }}

    QPushButton#Primary:hover {{
        background-color: {ACCENT_HOVER};
        border-color: {ACCENT_HOVER};
    }}

    QPushButton#Primary:pressed {{
        background-color: {ACCENT_PRESSED};
    }}

    QPushButton#Primary:disabled {{
        background-color: {SURFACE_RAISED};
        border-color: {BORDER};
        color: {TEXT_FAINT};
    }}

    QPushButton#Danger {{
        border-color: {TONE_COLORS[Tone.DANGER]};
        color: {TONE_COLORS[Tone.DANGER]};
    }}

    QListWidget {{
        background-color: transparent;
        border: none;
        outline: none;
    }}

    QListWidget::item {{
        background-color: {SURFACE_RAISED};
        border: 1px solid {BORDER};
        border-radius: 10px;
        padding: 12px 14px;
        margin-bottom: 8px;
        color: {TEXT};
    }}

    QListWidget::item:hover {{
        border-color: {TEXT_FAINT};
    }}

    QListWidget::item:selected {{
        border-color: {ACCENT};
        background-color: rgba(91, 156, 255, 0.12);
    }}

    QPlainTextEdit {{
        background-color: #0b0e13;
        border: 1px solid {BORDER};
        border-radius: 8px;
        color: {TEXT_MUTED};
        font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
        font-size: 11px;
        selection-background-color: {ACCENT};
    }}

    QScrollBar:vertical {{
        background: transparent;
        width: 10px;
        margin: 2px;
    }}

    QScrollBar::handle:vertical {{
        background: {BORDER};
        border-radius: 4px;
        min-height: 30px;
    }}

    QScrollBar::handle:vertical:hover {{
        background: {TEXT_FAINT};
    }}

    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}

    QSplitter::handle {{
        background-color: {BORDER};
        width: 1px;
    }}

    QToolTip {{
        background-color: {SURFACE_RAISED};
        color: {TEXT};
        border: 1px solid {BORDER};
        padding: 6px;
    }}
    """
