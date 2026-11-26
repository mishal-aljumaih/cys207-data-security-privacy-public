"""
Home-NIDS v2.9 - In-App Notification Center & Windows Toast Controls (Phase 3.4)
================================================================================
Provides the enterprise SOC Notification Center interface backed by SQLite
(`notifications` table), with unread counters, severity/category/status filtering,
read/unread management, audit-logged alert acknowledgment, deep-linking to related
alerts/devices, and a 1-click native Windows Toast test action.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Callable, Optional

from .soc_widgets import COLORS, FONTS, create_page_header, configure_tree_severity_tags
from ..models.database import get_db
from ..core.notification_manager import get_notification_manager


class NotificationCenterFrame(tk.Frame):
    """Enterprise SOC In-App Notification Center."""

    def __init__(
        self,
        master,
        on_navigate_alert: Optional[Callable[[], None]] = None,
        on_open_target: Optional[Callable[[str, str], None]] = None,
    ):
        super().__init__(master, bg=COLORS["bg_root"])
        self.on_navigate_alert = on_navigate_alert
        self.on_open_target = on_open_target
        self.sev_var = tk.StringVar(value="ALL")
        self.cat_var = tk.StringVar(value="ALL")
        self.state_var = tk.StringVar(value="ALL")

        _, right = create_page_header(
            self,
            "Notification Center",
            "In-app alert inbox, Windows desktop toast status, and deep-linked incident navigation",
        )

        self.unread_badge_var = tk.StringVar(value="UNREAD: 0")
        tk.Label(
            right,
            textvariable=self.unread_badge_var,
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["mono_bold"],
            padx=10,
            pady=5,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        ).pack(side=tk.LEFT, padx=(0, 8))

        tk.Button(
            right,
            text="Test Windows Toast",
            command=self.send_test_toast,
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=4)

        tk.Button(
            right,
            text="Mark Selected Read",
            command=self.mark_selected_read,
            bg=COLORS["accent_blue"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=4)

        tk.Button(
            right,
            text="Mark All Read",
            command=self.mark_all_read,
            bg=COLORS["accent_teal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=4)

        # Filter Toolbar
        toolbar = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=8,
        )
        toolbar.pack(fill=tk.X, padx=16, pady=(0, 8))

        tk.Label(
            toolbar, text="SEVERITY:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).pack(side=tk.LEFT, padx=(0, 6))
        sev_cb = ttk.Combobox(
            toolbar,
            textvariable=self.sev_var,
            values=("ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"),
            state="readonly",
            width=11,
        )
        sev_cb.pack(side=tk.LEFT, padx=(0, 14))
        sev_cb.bind("<<ComboboxSelected>>", lambda _e: self.refresh_notifications())

        tk.Label(
            toolbar, text="CATEGORY:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).pack(side=tk.LEFT, padx=(0, 6))
        cat_cb = ttk.Combobox(
            toolbar,
            textvariable=self.cat_var,
            values=("ALL", "THREAT_ALERT", "DEVICE_DISCOVERY", "QUARANTINE", "ROUTER"),
            state="readonly",
            width=16,
        )
        cat_cb.pack(side=tk.LEFT, padx=(0, 14))
        cat_cb.bind("<<ComboboxSelected>>", lambda _e: self.refresh_notifications())

        tk.Label(
            toolbar, text="STATUS:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).pack(side=tk.LEFT, padx=(0, 6))
        st_cb = ttk.Combobox(
            toolbar,
            textvariable=self.state_var,
            values=("ALL", "UNREAD", "READ"),
            state="readonly",
            width=11,
        )
        st_cb.pack(side=tk.LEFT, padx=(0, 14))
        st_cb.bind("<<ComboboxSelected>>", lambda _e: self.refresh_notifications())

        tk.Button(
            toolbar,
            text="Acknowledge & Open Related Alert / Asset",
            command=self.open_selected_target,
            bg=COLORS["normal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=3,
            cursor="hand2",
        ).pack(side=tk.RIGHT)

        # Table Card
        table_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        table_card.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 14))
        tk.Frame(table_card, bg=COLORS["accent_cyan"], height=2).pack(fill=tk.X, side=tk.TOP)

        cols = ("id", "timestamp", "state", "severity", "category", "target", "title", "message")
        self.tree = ttk.Treeview(table_card, columns=cols, show="headings", style="Dark.Treeview")
        configure_tree_severity_tags(self.tree)

        self.tree.heading("id", text="ID")
        self.tree.heading("timestamp", text="TIMESTAMP")
        self.tree.heading("state", text="STATE")
        self.tree.heading("severity", text="SEVERITY")
        self.tree.heading("category", text="CATEGORY")
        self.tree.heading("target", text="DEVICE / IP")
        self.tree.heading("title", text="NOTIFICATION TITLE")
        self.tree.heading("message", text="SUMMARY / EVIDENCE")

        self.tree.column("id", width=55, anchor=tk.CENTER)
        self.tree.column("timestamp", width=140)
        self.tree.column("state", width=80, anchor=tk.CENTER)
        self.tree.column("severity", width=85, anchor=tk.CENTER)
        self.tree.column("category", width=130)
        self.tree.column("target", width=120)
        self.tree.column("title", width=200)
        self.tree.column("message", width=340)

        self.tree.bind("<Double-1>", lambda _e: self.open_selected_target())

        sb = ttk.Scrollbar(table_card, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscroll=sb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=1, pady=1)
        sb.pack(side=tk.RIGHT, fill=tk.Y)

        self.refresh_notifications()

    def send_test_toast(self):
        res = get_notification_manager().notify(
            severity="HIGH",
            category="THREAT_ALERT",
            title="SOC Notification Self-Test",
            message="Verified native Windows desktop toast & in-app inbox delivery.",
            target_ip="127.0.0.1",
            force_toast=True,
        )
        self.refresh_notifications()
        if res.get("recorded"):
            messagebox.showinfo(
                "Notification Dispatched",
                "Recorded self-test notification in SQLite inbox and triggered Windows desktop toast.",
            )

    def mark_selected_read(self):
        sel = self.tree.selection()
        if not sel:
            return
        db = get_db()
        audit_entries = []
        with db._lock:
            conn = db._connect()
            try:
                with conn:
                    for item in sel:
                        vals = self.tree.item(item, "values")
                        if vals:
                            nid = int(vals[0])
                            conn.execute("UPDATE notifications SET is_read = 1 WHERE id = ?", (nid,))
                            audit_entries.append((
                                f"Notification #{nid} ({vals[5]})",
                                f"Operator acknowledged notification: {vals[6]}",
                            ))
            finally:
                conn.close()
        for target_str, detail_str in audit_entries:
            db.insert_audit_log("ALERT_ACK", target_str, "SUCCESS", detail_str)
        self.refresh_notifications()

    def open_selected_target(self):
        sel = self.tree.selection()
        if not sel:
            if self.on_navigate_alert:
                self.on_navigate_alert()
            return
        vals = self.tree.item(sel[0], "values")
        if not vals:
            return
        cat = str(vals[4])
        target_ip = str(vals[5])
        self.mark_selected_read()
        if self.on_open_target:
            self.on_open_target(cat, target_ip)
        elif self.on_navigate_alert:
            self.on_navigate_alert()

    def mark_all_read(self):
        db = get_db()
        with db._lock:
            conn = db._connect()
            try:
                with conn:
                    conn.execute("UPDATE notifications SET is_read = 1 WHERE is_read = 0;")
            finally:
                conn.close()
        db.insert_audit_log("ALERT_ACK", "All Unread Notifications", "SUCCESS", "Operator marked all notifications as read")
        self.refresh_notifications()

    def get_unread_count(self) -> int:
        db = get_db()
        with db._lock:
            conn = db._connect()
            try:
                return int(conn.execute("SELECT COUNT(*) FROM notifications WHERE is_read = 0").fetchone()[0])
            finally:
                conn.close()

    def refresh_notifications(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        db = get_db()
        clauses = []
        params = []
        sev = self.sev_var.get().upper()
        if sev != "ALL":
            clauses.append("UPPER(severity) = ?")
            params.append(sev)
        cat = self.cat_var.get().upper()
        if cat != "ALL":
            clauses.append("UPPER(category) = ?")
            params.append(cat)
        st = self.state_var.get().upper()
        if st == "UNREAD":
            clauses.append("is_read = 0")
        elif st == "READ":
            clauses.append("is_read = 1")

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with db._lock:
            conn = db._connect()
            try:
                rows = conn.execute(
                    f"SELECT * FROM notifications {where_sql} ORDER BY id DESC LIMIT 300",
                    params,
                ).fetchall()
                unread = int(conn.execute("SELECT COUNT(*) FROM notifications WHERE is_read = 0").fetchone()[0])
            finally:
                conn.close()

        self.unread_badge_var.set(f"UNREAD: {unread}")
        for r in rows:
            sev_val = str(r["severity"]).upper()
            state_str = "UNREAD" if int(r["is_read"]) == 0 else "READ"
            self.tree.insert(
                "",
                tk.END,
                values=(
                    r["id"],
                    str(r["timestamp"])[:19],
                    state_str,
                    sev_val,
                    r["category"],
                    r["target_ip"],
                    r["title"],
                    r["message"],
                ),
                tags=(sev_val.lower(),),
            )
