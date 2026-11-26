"""
Home-NIDS v3.0 - Restrained Charcoal Desktop Design System (PySide6 / Qt 6)
===========================================================================
Visual design inspired by GlassWire, Little Snitch, Wireshark, and Linear:
- Main background:   #121316
- Surface / Panel:   #1A1C20
- Elevated Surface:  #21242B
- Subtle Border:     #2A2D34
- Primary Text:      #F3F4F6
- Secondary Text:    #9CA3AF
- Muted Text:        #6B7280
- Primary Accent:    #10B981 (Restrained Emerald)
- Severity Only:     Critical #EF4444 | High #F97316 | Medium #EAB308 | Low #3B82F6

Strictly avoids neon cyan borders, oversized rounded KPI cards, sci-fi banners,
and excessive all-caps headers.
"""

from typing import Dict


PALETTE: Dict[str, str] = {
    "bg_main": "#121316",
    "bg_surface": "#1A1C20",
    "bg_elevated": "#21242B",
    "bg_hover": "#252830",
    "border": "#2A2D34",
    "border_subtle": "#22252B",
    "text_primary": "#F3F4F6",
    "text_secondary": "#9CA3AF",
    "text_muted": "#6B7280",
    "accent": "#10B981",
    "accent_hover": "#059669",
    "accent_subtle": "#132A23",
    "critical": "#EF4444",
    "high": "#F97316",
    "medium": "#EAB308",
    "low": "#3B82F6",
    "simulated": "#8B5CF6",
}


def severity_color(severity: str, is_simulated: bool = False) -> str:
    """Return the restrained semantic color hex for a severity level or simulated event."""
    if is_simulated:
        return PALETTE["simulated"]
    s = str(severity or "LOW").upper()
    if s == "CRITICAL":
        return PALETTE["critical"]
    if s == "HIGH":
        return PALETTE["high"]
    if s == "MEDIUM":
        return PALETTE["medium"]
    return PALETTE["accent"]



def build_charcoal_stylesheet() -> str:
    """Return the global Qt Style Sheet (QSS) for the restrained charcoal desktop theme."""
    p = PALETTE
    return f"""
    QMainWindow, QWidget {{
        background-color: {p['bg_main']};
        color: {p['text_primary']};
        font-family: "Segoe UI", -apple-system, sans-serif;
        font-size: 13px;
    }}

    QLabel {{
        background-color: transparent;
    }}

    /* Top Header Toolbar */
    QFrame#TopToolbar {{
        background-color: {p['bg_surface']};
        border-bottom: 1px solid {p['border']};
    }}

    /* Segmented Workspace Switcher Container */
    QFrame#WorkspaceSwitcher {{
        background-color: {p['bg_main']};
        border: 1px solid {p['border']};
        border-radius: 6px;
    }}

    QPushButton[class="nav_tab"] {{
        background-color: transparent;
        color: {p['text_secondary']};
        border: none;
        border-radius: 4px;
        padding: 6px 16px;
        font-size: 13px;
        font-weight: 500;
    }}
    QPushButton[class="nav_tab"]:hover {{
        color: {p['text_primary']};
        background-color: {p['bg_elevated']};
    }}
    QPushButton[class="nav_tab"][active="true"] {{
        background-color: {p['bg_elevated']};
        color: {p['text_primary']};
        border: 1px solid {p['border']};
        font-weight: 600;
    }}

    /* Surface Panels & Master-Detail Panes */
    QFrame[class="surface_panel"] {{
        background-color: {p['bg_surface']};
        border: 1px solid {p['border']};
        border-radius: 6px;
    }}

    QFrame[class="toolbar_strip"] {{
        background-color: {p['bg_surface']};
        border: 1px solid {p['border']};
        border-radius: 5px;
    }}

    /* Standard Buttons */
    QPushButton {{
        background-color: {p['bg_elevated']};
        color: {p['text_primary']};
        border: 1px solid {p['border']};
        border-radius: 5px;
        padding: 5px 12px;
        font-weight: 500;
    }}
    QPushButton:hover {{
        background-color: {p['bg_hover']};
    }}
    QPushButton:disabled {{
        color: {p['text_muted']};
        background-color: {p['bg_surface']};
        border-color: {p['border_subtle']};
    }}

    QPushButton[class="primary_btn"] {{
        background-color: {p['accent']};
        color: #09130F;
        border: 1px solid {p['accent']};
        font-weight: 600;
    }}
    QPushButton[class="primary_btn"]:hover {{
        background-color: {p['accent_hover']};
        color: #FFFFFF;
    }}

    QPushButton[class="danger_btn"] {{
        background-color: #2B1619;
        color: {p['critical']};
        border: 1px solid #4C1D24;
        font-weight: 600;
    }}
    QPushButton[class="danger_btn"]:hover {{
        background-color: {p['critical']};
        color: #FFFFFF;
    }}

    /* Inputs & Comboboxes */
    QLineEdit, QComboBox {{
        background-color: {p['bg_main']};
        color: {p['text_primary']};
        border: 1px solid {p['border']};
        border-radius: 4px;
        padding: 4px 8px;
        selection-background-color: {p['accent']};
    }}
    QLineEdit:focus, QComboBox:focus {{
        border-color: {p['accent']};
    }}
    QComboBox::drop-down {{
        border: none;
        width: 20px;
    }}
    QComboBox QAbstractItemView {{
        background-color: {p['bg_surface']};
        color: {p['text_primary']};
        border: 1px solid {p['border']};
        selection-background-color: {p['bg_elevated']};
    }}

    /* Tables & Data Grids (Wireshark / Little Snitch style) */
    QTableWidget, QTableView, QTreeWidget {{
        background-color: {p['bg_surface']};
        alternate-background-color: #16181C;
        color: {p['text_primary']};
        gridline-color: {p['border_subtle']};
        border: 1px solid {p['border']};
        border-radius: 5px;
        selection-background-color: #222B38;
        selection-color: {p['text_primary']};
        outline: none;
    }}
    QHeaderView::section {{
        background-color: {p['bg_main']};
        color: {p['text_secondary']};
        border: none;
        border-bottom: 1px solid {p['border']};
        border-right: 1px solid {p['border_subtle']};
        padding: 6px 8px;
        font-size: 12px;
        font-weight: 600;
    }}

    /* Splitters */
    QSplitter::handle {{
        background-color: {p['border']};
    }}
    QSplitter::handle:horizontal {{
        width: 1px;
    }}
    QSplitter::handle:vertical {{
        height: 1px;
    }}

    /* Text Console / Inspector */
    QPlainTextEdit, QTextEdit {{
        background-color: {p['bg_main']};
        color: {p['text_primary']};
        border: 1px solid {p['border']};
        border-radius: 5px;
        font-family: "Consolas", "Cascadia Mono", monospace;
        font-size: 12px;
        padding: 6px;
    }}

    /* Scrollbars */
    QScrollBar:vertical {{
        background: {p['bg_surface']};
        width: 10px;
        margin: 0px;
    }}
    QScrollBar::handle:vertical {{
        background: {p['border']};
        min-height: 24px;
        border-radius: 4px;
        margin: 2px;
    }}
    QScrollBar::handle:vertical:hover {{
        background: {p['text_muted']};
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}

    /* Sub-Tabs (QTabWidget) */
    QTabWidget::pane {{
        background-color: {p['bg_surface']};
        border: 1px solid {p['border']};
        border-radius: 5px;
        top: -1px;
    }}
    QTabBar::tab {{
        background-color: {p['bg_main']};
        color: {p['text_secondary']};
        border: 1px solid {p['border']};
        border-bottom: none;
        border-top-left-radius: 4px;
        border-top-right-radius: 4px;
        padding: 6px 14px;
        margin-right: 2px;
        font-size: 12px;
        font-weight: 500;
    }}
    QTabBar::tab:selected {{
        background-color: {p['bg_surface']};
        color: {p['text_primary']};
        font-weight: 600;
    }}
    QTabBar::tab:hover:!selected {{
        background-color: {p['bg_elevated']};
        color: {p['text_primary']};
    }}

    /* Bottom Status Bar */
    QStatusBar {{
        background-color: {p['bg_surface']};
        color: {p['text_secondary']};
        border-top: 1px solid {p['border']};
        font-size: 12px;
    }}
    """
