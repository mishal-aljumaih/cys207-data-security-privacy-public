"""
Home-NIDS v2.9 - Enterprise SOC Theme, Styling & Reusable UI Components
=======================================================================
Centralizes the dark SOC color system, typography, custom ttk styles
(Treeview, Combobox, Scrollbar, Entry), metric cards with top accent bars,
and section headers.
"""

import tkinter as tk
from tkinter import ttk
from typing import Dict, Tuple


COLORS: Dict[str, str] = {
    "bg_root": "#0B1220",
    "bg_sidebar": "#111827",
    "bg_card": "#182334",
    "bg_card_alt": "#131C2B",
    "bg_input": "#0B1220",
    "border": "#293548",
    "text_primary": "#E5E7EB",
    "text_secondary": "#94A3B8",
    "text_muted": "#94A3B8",
    "accent_cyan": "#38BDF8",
    "accent_teal": "#14B8A6",
    "accent_blue": "#3B82F6",
    "critical": "#EF4444",
    "high": "#F97316",
    "medium": "#EAB308",
    "low": "#3B82F6",
    "normal": "#22C55E",
    "success": "#22C55E",
    "warning": "#EAB308",
    "danger": "#EF4444",
}

FONTS: Dict[str, Tuple] = {
    "brand": ("Segoe UI", 12, "bold"),
    "page_title": ("Segoe UI", 14, "bold"),
    "title": ("Segoe UI", 14, "bold"),
    "section": ("Segoe UI", 10, "bold"),
    "subtitle": ("Segoe UI", 10, "bold"),
    "kpi_val": ("Consolas", 18, "bold"),
    "kpi_sub": ("Consolas", 8),
    "kpi_label": ("Segoe UI", 8, "bold"),
    "body": ("Segoe UI", 9),
    "body_bold": ("Segoe UI", 9, "bold"),
    "mono": ("Consolas", 9),
    "mono_bold": ("Consolas", 9, "bold"),
    "mono_sm": ("Consolas", 8),
}


def apply_soc_style(root: tk.Misc):
    """Configure enterprise dark SOC ttk styles for Treeview, Combobox, and Scrollbar."""
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass

    style.configure(
        "Dark.Treeview",
        background=COLORS["bg_card"],
        foreground=COLORS["text_primary"],
        fieldbackground=COLORS["bg_card"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["bg_card"],
        darkcolor=COLORS["bg_card"],
        borderwidth=0,
        rowheight=26,
        font=FONTS["mono"],
    )
    style.configure(
        "Dark.Treeview.Heading",
        background=COLORS["bg_sidebar"],
        foreground=COLORS["text_secondary"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["bg_sidebar"],
        darkcolor=COLORS["bg_sidebar"],
        borderwidth=1,
        relief="flat",
        padding=(8, 6),
        font=FONTS["kpi_label"],
    )
    style.map(
        "Dark.Treeview",
        background=[("selected", "#1E3A5F")],
        foreground=[("selected", "#FFFFFF")],
    )
    style.map(
        "Dark.Treeview.Heading",
        background=[("active", COLORS["bg_card"])],
        foreground=[("active", COLORS["accent_cyan"])],
    )

    style.configure(
        "TCombobox",
        fieldbackground=COLORS["bg_input"],
        background=COLORS["bg_sidebar"],
        foreground=COLORS["text_primary"],
        arrowcolor=COLORS["accent_cyan"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["border"],
        darkcolor=COLORS["border"],
        padding=4,
    )
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", COLORS["bg_input"])],
        selectbackground=[("readonly", COLORS["bg_input"])],
        selectforeground=[("readonly", COLORS["text_primary"])],
        foreground=[("readonly", COLORS["text_primary"])],
    )

    style.configure(
        "Vertical.TScrollbar",
        background=COLORS["bg_card"],
        troughcolor=COLORS["bg_sidebar"],
        bordercolor=COLORS["bg_sidebar"],
        arrowcolor=COLORS["text_secondary"],
        gripcount=0,
    )


def configure_tree_severity_tags(tree: ttk.Treeview):
    """Apply consistent SOC severity & origin row coloring to a Treeview."""
    tree.tag_configure("critical", foreground=COLORS["critical"], background="#1F121A")
    tree.tag_configure("high", foreground=COLORS["high"], background="#1F1814")
    tree.tag_configure("medium", foreground=COLORS["medium"])
    tree.tag_configure("low", foreground=COLORS["low"])
    tree.tag_configure("normal", foreground=COLORS["normal"])
    tree.tag_configure("simulated", foreground=COLORS["accent_teal"])
    tree.tag_configure("even", background=COLORS["bg_card"])
    tree.tag_configure("odd", background=COLORS["bg_card_alt"])


def create_page_header(parent: tk.Misc, title: str, subtitle: str = "") -> Tuple[tk.Frame, tk.Frame]:
    """Create a standardized SOC page header with title, breadcrumb subtitle, and right action bar."""
    bar = tk.Frame(parent, bg=COLORS["bg_root"])
    bar.pack(fill=tk.X, padx=16, pady=(12, 8))

    left = tk.Frame(bar, bg=COLORS["bg_root"])
    left.pack(side=tk.LEFT)

    tk.Label(
        left,
        text=title.upper(),
        bg=COLORS["bg_root"],
        fg=COLORS["text_primary"],
        font=FONTS["page_title"],
    ).pack(anchor=tk.W)

    if subtitle:
        tk.Label(
            left,
            text=subtitle,
            bg=COLORS["bg_root"],
            fg=COLORS["text_secondary"],
            font=FONTS["body"],
        ).pack(anchor=tk.W, pady=(1, 0))

    right = tk.Frame(bar, bg=COLORS["bg_root"])
    right.pack(side=tk.RIGHT)
    return bar, right


def create_metric_card(
    parent: tk.Misc,
    label: str,
    value_var: tk.StringVar,
    sub_var: tk.StringVar,
    accent_color: str,
) -> tk.Frame:
    """Create a compact enterprise SOC metric card with a 2px top accent border."""
    outer = tk.Frame(
        parent,
        bg=COLORS["bg_card"],
        highlightbackground=COLORS["border"],
        highlightthickness=1,
    )
    accent = tk.Frame(outer, bg=accent_color, height=2)
    accent.pack(fill=tk.X, side=tk.TOP)

    inner = tk.Frame(outer, bg=COLORS["bg_card"], padx=10, pady=8)
    inner.pack(fill=tk.BOTH, expand=True)

    tk.Label(
        inner,
        text=label.upper(),
        bg=COLORS["bg_card"],
        fg=COLORS["text_secondary"],
        font=FONTS["kpi_label"],
    ).pack(anchor=tk.W)

    tk.Label(
        inner,
        textvariable=value_var,
        bg=COLORS["bg_card"],
        fg=COLORS["text_primary"],
        font=FONTS["kpi_val"],
    ).pack(anchor=tk.W, pady=(2, 1))

    tk.Label(
        inner,
        textvariable=sub_var,
        bg=COLORS["bg_card"],
        fg=accent_color,
        font=FONTS["kpi_sub"],
    ).pack(anchor=tk.W)

    return outer
