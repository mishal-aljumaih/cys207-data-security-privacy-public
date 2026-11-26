"""
Home-NIDS v2.9 - Security Audit Log UI (Phase 3.2 Layout)
=========================================================
Displays immutable administrative and security actions recorded in the
SQLite `audit_logs` table (trust changes, quarantine actions, router auth,
report exports, and settings updates).
"""

import tkinter as tk
from tkinter import ttk

from .soc_widgets import COLORS, FONTS, create_page_header
from ..models.database import get_db


class SecurityAuditLogFrame(tk.Frame):
    """Enterprise SOC Immutable Security Audit Trail."""

    def __init__(self, master):
        super().__init__(master, bg=COLORS["bg_root"])
        self.action_filter = tk.StringVar(value="ALL")
        self.search_var = tk.StringVar(value="")

        _, right = create_page_header(
            self,
            "Security Audit Log",
            "Read-only administrative, device trust, router, and policy audit trail (SQLite WAL)",
        )

        self.count_var = tk.StringVar(value="RECORDS: 0")
        tk.Label(
            right,
            textvariable=self.count_var,
            bg=COLORS["bg_card"],
            fg=COLORS["accent_teal"],
            font=FONTS["mono_bold"],
            padx=10,
            pady=5,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        ).pack(side=tk.LEFT, padx=(0, 8))

        tk.Button(
            right,
            text="Refresh Audit Log",
            command=self.refresh_audit,
            bg=COLORS["accent_blue"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT)

        # Filter Bar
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
            fbar, text="ACTION CATEGORY:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).pack(side=tk.LEFT, padx=(0, 6))
        act_cb = ttk.Combobox(
            fbar,
            textvariable=self.action_filter,
            values=(
                "ALL",
                "DEVICE_TRUST",
                "QUARANTINE",
                "ROUTER_CONFIG",
                "CAPTURE_CONTROL",
                "REPORT_EXPORT",
                "SETTINGS_CHANGE",
            ),
            state="readonly",
            width=18,
        )
        act_cb.pack(side=tk.LEFT, padx=(0, 16))
        act_cb.bind("<<ComboboxSelected>>", lambda _e: self.refresh_audit())

        tk.Label(
            fbar, text="SEARCH TARGET / DETAILS:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).pack(side=tk.LEFT, padx=(0, 6))
        ent = tk.Entry(
            fbar,
            textvariable=self.search_var,
            font=FONTS["mono"],
            bg=COLORS["bg_input"],
            fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"],
            relief=tk.FLAT,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            width=26,
        )
        ent.pack(side=tk.LEFT, ipady=3, padx=(0, 8))
        ent.bind("<Return>", lambda _e: self.refresh_audit())

        tk.Button(
            fbar,
            text="Filter",
            command=self.refresh_audit,
            bg=COLORS["accent_teal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=10,
            cursor="hand2",
        ).pack(side=tk.LEFT)

        # Table Card
        table_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        table_card.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 14))

        cols = ("id", "timestamp", "action_type", "target", "result", "details")
        self.tree = ttk.Treeview(table_card, columns=cols, show="headings", style="Dark.Treeview")
        self.tree.tag_configure("success", foreground=COLORS["normal"])
        self.tree.tag_configure("denied", foreground=COLORS["critical"])

        self.tree.heading("id", text="ID")
        self.tree.heading("timestamp", text="TIMESTAMP")
        self.tree.heading("action_type", text="ACTION TYPE")
        self.tree.heading("target", text="TARGET")
        self.tree.heading("result", text="RESULT")
        self.tree.heading("details", text="AUDIT DETAILS")

        self.tree.column("id", width=55, anchor=tk.CENTER)
        self.tree.column("timestamp", width=145)
        self.tree.column("action_type", width=150)
        self.tree.column("target", width=160)
        self.tree.column("result", width=100, anchor=tk.CENTER)
        self.tree.column("details", width=480)

        sb = ttk.Scrollbar(table_card, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscroll=sb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=1, pady=1)
        sb.pack(side=tk.RIGHT, fill=tk.Y)

        self.refresh_audit()

    def refresh_audit(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        rows = get_db().query_audit_logs(limit=400)
        act = self.action_filter.get().upper()
        q = self.search_var.get().strip().lower()

        shown = 0
        for r in rows:
            atype = str(r.get("action_type", "")).upper()
            if act != "ALL" and act not in atype:
                continue
            if q and q not in f"{r.get('target', '')} {r.get('details', '')} {atype}".lower():
                continue
            shown += 1
            res_str = str(r.get("result", "SUCCESS")).upper()
            tag = "denied" if "FAIL" in res_str or "DENIED" in res_str or "ABORT" in res_str else "success"
            self.tree.insert(
                "",
                tk.END,
                values=(
                    r.get("id", ""),
                    str(r.get("timestamp", ""))[:19],
                    atype,
                    r.get("target", ""),
                    res_str,
                    r.get("details", ""),
                ),
                tags=(tag,),
            )
        self.count_var.set(f"RECORDS: {shown}")
