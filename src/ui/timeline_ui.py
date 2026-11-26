"""
Home-NIDS v2.9 - Enterprise SOC Multi-Lane Attack Timeline
==========================================================
Displays real and simulated security alerts across a 4-lane severity
swimlane Canvas (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) and a synchronized
chronological forensic table backed by SQLite pagination.
"""

import tkinter as tk
from tkinter import ttk
from typing import List, Dict, Any

from .soc_widgets import COLORS, FONTS, create_page_header, configure_tree_severity_tags
from ..models.storage import load_alerts_paginated


class AttackTimelineFrame(tk.Frame):
    """Enterprise SOC Multi-Lane Chronological Attack Timeline."""

    def __init__(self, master):
        super().__init__(master, bg=COLORS["bg_root"])
        self.sev_var = tk.StringVar(value="ALL")
        self.origin_var = tk.StringVar(value="ALL")
        self.type_var = tk.StringVar(value="")
        self.order_var = tk.StringVar(value="Newest First")
        self.page_size_var = tk.IntVar(value=50)
        self.current_page = 1
        self.total_pages = 1
        self._items: List[Dict[str, Any]] = []

        _, right = create_page_header(
            self,
            "Attack & Event Timeline",
            "Multi-lane severity swimlane correlation and chronological SQLite event stream",
        )

        tk.Button(
            right,
            text="Refresh Timeline",
            command=self.refresh_timeline,
            bg=COLORS["accent_blue"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT)

        # Filter Toolbar
        fbar = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=8,
        )
        fbar.pack(fill=tk.X, padx=16, pady=(0, 8))

        tk.Label(
            fbar, text="ORIGIN:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).pack(side=tk.LEFT, padx=(0, 6))
        origin_cb = ttk.Combobox(
            fbar,
            textvariable=self.origin_var,
            values=("ALL", "REAL", "SIMULATED"),
            state="readonly",
            width=12,
        )
        origin_cb.pack(side=tk.LEFT, padx=(0, 14))
        origin_cb.bind("<<ComboboxSelected>>", lambda _e: self._on_filter_change())

        tk.Label(
            fbar, text="SEVERITY:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).pack(side=tk.LEFT, padx=(0, 6))
        sev_cb = ttk.Combobox(
            fbar,
            textvariable=self.sev_var,
            values=("ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"),
            state="readonly",
            width=11,
        )
        sev_cb.pack(side=tk.LEFT, padx=(0, 14))
        sev_cb.bind("<<ComboboxSelected>>", lambda _e: self._on_filter_change())

        tk.Label(
            fbar, text="FILTER (TYPE / IP):", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).pack(side=tk.LEFT, padx=(0, 6))
        ent = tk.Entry(
            fbar,
            textvariable=self.type_var,
            font=FONTS["mono"],
            bg=COLORS["bg_input"],
            fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"],
            relief=tk.FLAT,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            width=22,
        )
        ent.pack(side=tk.LEFT, ipady=3, padx=(0, 10))
        ent.bind("<Return>", lambda _e: self._on_filter_change())

        tk.Label(
            fbar, text="ORDER:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).pack(side=tk.LEFT, padx=(4, 6))
        ord_cb = ttk.Combobox(
            fbar,
            textvariable=self.order_var,
            values=("Newest First", "Oldest First"),
            state="readonly",
            width=13,
        )
        ord_cb.pack(side=tk.LEFT, padx=(0, 10))
        ord_cb.bind("<<ComboboxSelected>>", lambda _e: self._on_filter_change())

        tk.Button(
            fbar,
            text="Apply Filters",
            command=self._on_filter_change,
            bg=COLORS["accent_teal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=3,
            cursor="hand2",
        ).pack(side=tk.LEFT)

        # Multi-Lane Severity Swimlane Canvas Card
        tl_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        tl_card.pack(fill=tk.X, padx=16, pady=(0, 8))
        tk.Frame(tl_card, bg=COLORS["accent_cyan"], height=2).pack(fill=tk.X, side=tk.TOP)

        tl_inner = tk.Frame(tl_card, bg=COLORS["bg_card"], padx=10, pady=6)
        tl_inner.pack(fill=tk.X)

        tl_head = tk.Frame(tl_inner, bg=COLORS["bg_card"])
        tl_head.pack(fill=tk.X, pady=(0, 4))
        tk.Label(
            tl_head,
            text="SEVERITY SWIMLANE MATRIX (SOLID CIRCLE = REAL DETECTION  |  HOLLOW TEAL SQUARE = SIMULATED EVENT)",
            bg=COLORS["bg_card"],
            fg=COLORS["text_secondary"],
            font=FONTS["kpi_label"],
        ).pack(side=tk.LEFT)

        self.canvas = tk.Canvas(
            tl_inner,
            bg=COLORS["bg_root"],
            height=135,
            highlightthickness=0,
        )
        self.canvas.pack(fill=tk.X)
        self.canvas.bind("<Configure>", lambda _e: self._draw_timeline_strip())

        # Chronological Data Grid
        table_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        table_card.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 8))

        cols = ("timestamp", "origin", "severity", "type", "src_ip", "dst_ip", "proto", "status", "details")
        self.tree = ttk.Treeview(table_card, columns=cols, show="headings", style="Dark.Treeview")
        configure_tree_severity_tags(self.tree)

        self.tree.heading("timestamp", text="TIMESTAMP")
        self.tree.heading("origin", text="ORIGIN")
        self.tree.heading("severity", text="SEVERITY")
        self.tree.heading("type", text="DETECTION TYPE")
        self.tree.heading("src_ip", text="SOURCE IP")
        self.tree.heading("dst_ip", text="DESTINATION IP")
        self.tree.heading("proto", text="PROTO")
        self.tree.heading("status", text="CLASSIFICATION")
        self.tree.heading("details", text="DETECTION EVIDENCE / REASON")

        self.tree.column("timestamp", width=140)
        self.tree.column("origin", width=85, anchor=tk.CENTER)
        self.tree.column("severity", width=85, anchor=tk.CENTER)
        self.tree.column("type", width=155)
        self.tree.column("src_ip", width=115)
        self.tree.column("dst_ip", width=115)
        self.tree.column("proto", width=65, anchor=tk.CENTER)
        self.tree.column("status", width=135, anchor=tk.CENTER)
        self.tree.column("details", width=270)

        sb = ttk.Scrollbar(table_card, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscroll=sb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=1, pady=1)
        sb.pack(side=tk.RIGHT, fill=tk.Y)

        # Pagination Bar
        pager = tk.Frame(self, bg=COLORS["bg_root"])
        pager.pack(fill=tk.X, padx=16, pady=(0, 12))

        tk.Button(
            pager, text="Prev Page", command=self._prev_page,
            bg=COLORS["bg_card"], fg=COLORS["text_primary"], font=FONTS["body_bold"],
            relief=tk.FLAT, padx=10, pady=3, cursor="hand2"
        ).pack(side=tk.LEFT)

        self.page_var = tk.StringVar(value="Page 1 of 1 (Total: 0)")
        tk.Label(
            pager, textvariable=self.page_var,
            bg=COLORS["bg_root"], fg=COLORS["text_secondary"], font=FONTS["mono_bold"]
        ).pack(side=tk.LEFT, padx=14)

        tk.Button(
            pager, text="Next Page", command=self._next_page,
            bg=COLORS["bg_card"], fg=COLORS["text_primary"], font=FONTS["body_bold"],
            relief=tk.FLAT, padx=10, pady=3, cursor="hand2"
        ).pack(side=tk.LEFT)

        tk.Label(
            pager, text="ROWS PER PAGE:", bg=COLORS["bg_root"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).pack(side=tk.RIGHT, padx=(8, 4))
        ps_cb = ttk.Combobox(pager, textvariable=self.page_size_var, values=(50, 100, 250), state="readonly", width=6)
        ps_cb.pack(side=tk.RIGHT)
        ps_cb.bind("<<ComboboxSelected>>", lambda _e: self._on_filter_change())

        self.refresh_timeline()

    def _on_filter_change(self):
        self.current_page = 1
        self.refresh_timeline()

    def _prev_page(self):
        if self.current_page > 1:
            self.current_page -= 1
            self.refresh_timeline()

    def _next_page(self):
        if self.current_page < self.total_pages:
            self.current_page += 1
            self.refresh_timeline()

    def refresh_timeline(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        res = load_alerts_paginated(
            page=self.current_page,
            page_size=int(self.page_size_var.get() or 50),
            severity=self.sev_var.get(),
            origin=self.origin_var.get(),
            search=self.type_var.get(),
            newest_first=(self.order_var.get() == "Newest First"),
        )
        self.current_page = res["page"]
        self.total_pages = res["total_pages"]
        self._items = res["items"]
        self.page_var.set(f"PAGE {res['page']} OF {res['total_pages']}  |  MATCHING EVENTS: {res['total']:,}")

        for alert in self._items:
            is_sim = bool(alert.get("is_simulated", False))
            sev = str(alert.get("severity", "LOW")).upper()
            origin = "SIMULATED" if is_sim else "REAL"
            status = "SIMULATED_EVENT" if is_sim else alert.get("classification", "CONFIRMED_THREAT")
            proto = str(alert.get("protocol", "IP")).upper()
            tag = "simulated" if is_sim else sev.lower()
            details = alert.get("details", "")
            hits = alert.get("hit_count", 1)
            if hits > 1:
                details = f"[x{hits}] {details}"

            self.tree.insert(
                "",
                tk.END,
                values=(
                    str(alert.get("timestamp", ""))[:19],
                    origin,
                    sev,
                    alert.get("alert_type", "UNKNOWN"),
                    alert.get("src_ip", ""),
                    alert.get("dst_ip", ""),
                    proto,
                    status,
                    details,
                ),
                tags=(tag,),
            )

        self._draw_timeline_strip()

    def _draw_timeline_strip(self):
        c = self.canvas
        c.delete("all")
        w = max(c.winfo_width(), 480)
        h = max(c.winfo_height(), 125)
        left_pad = 82
        right_pad = 24
        axis_y = h - 22

        lanes = [
            ("CRITICAL", 22, COLORS["critical"]),
            ("HIGH", 48, COLORS["high"]),
            ("MEDIUM", 74, COLORS["medium"]),
            ("LOW", 100, COLORS["low"]),
        ]

        # Draw horizontal swimlanes
        for label, y, col in lanes:
            c.create_line(left_pad, y, w - right_pad, y, fill="#162235", width=1, dash=(2, 4))
            c.create_text(10, y, text=label, anchor=tk.W, fill=col, font=FONTS["mono_sm"])

        c.create_line(left_pad, axis_y, w - right_pad, axis_y, fill=COLORS["border"], width=1)

        if not self._items:
            c.create_text(
                (left_pad + w - right_pad) / 2,
                h / 2 - 6,
                text="No events recorded for the selected filters.",
                fill=COLORS["text_secondary"],
                font=FONTS["body"],
            )
            return

        sev_y = {name: y for name, y, _ in lanes}
        sev_color = {name: col for name, _, col in lanes}

        shown = self._items[:50]
        n = len(shown)
        span = max(1, w - left_pad - right_pad)

        for idx, alert in enumerate(shown):
            x = left_pad + (span * idx / max(1, n - 1)) if n > 1 else (left_pad + w - right_pad) / 2
            sev = str(alert.get("severity", "LOW")).upper()
            y = sev_y.get(sev, 100)
            is_sim = bool(alert.get("is_simulated", False))
            color = COLORS["accent_teal"] if is_sim else sev_color.get(sev, COLORS["low"])

            c.create_line(x, axis_y, x, y, fill="#1E2D44", width=1)
            if is_sim:
                c.create_rectangle(x - 4, y - 4, x + 4, y + 4, fill=COLORS["bg_root"], outline=color, width=2)
            else:
                c.create_oval(x - 4, y - 4, x + 4, y + 4, fill=color, outline=color)

        first_ts = str(shown[0].get("timestamp", ""))[11:19]
        last_ts = str(shown[-1].get("timestamp", ""))[11:19]
        c.create_text(left_pad, axis_y + 11, text=first_ts, anchor=tk.W, fill=COLORS["text_secondary"], font=FONTS["mono_sm"])
        c.create_text(w - right_pad, axis_y + 11, text=last_ts, anchor=tk.E, fill=COLORS["text_secondary"], font=FONTS["mono_sm"])
