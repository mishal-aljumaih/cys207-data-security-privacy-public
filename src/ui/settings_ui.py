"""
Home-NIDS v2.9 - System & Detection Settings UI (Phase 3.2 Layout)
==================================================================
Provides configuration controls for notification preferences, detection
sensitivity thresholds, and SQLite database health/verification.
Persists application settings in `config/app_config.json`.
"""

import os
import tkinter as tk
from tkinter import ttk, messagebox

from .soc_widgets import COLORS, FONTS, create_page_header
from ..models.storage import PROJECT_ROOT, _read_json, _write_json
from ..models.database import get_db


APP_CONFIG_FILE = os.path.join(PROJECT_ROOT, "config", "app_config.json")

DEFAULT_SETTINGS = {
    "toast_notifications_enabled": True,
    "min_toast_severity": "HIGH",
    "notification_cooldown_sec": 30,
    "port_scan_threshold": 10,
    "ml_zscore_threshold": 3.5,
    "auto_discovery_interval_sec": 60,
}


def load_app_settings() -> dict:
    data = _read_json(APP_CONFIG_FILE, {})
    merged = dict(DEFAULT_SETTINGS)
    if isinstance(data, dict):
        merged.update(data)
    return merged


class SettingsFrame(tk.Frame):
    """Enterprise SOC System, Detection & Database Settings Page."""

    def __init__(self, master):
        super().__init__(master, bg=COLORS["bg_root"])
        self.settings = load_app_settings()

        _, right = create_page_header(
            self,
            "System & Policy Settings",
            "Detection thresholds, Windows notification preferences, and SQLite storage diagnostics",
        )

        tk.Button(
            right,
            text="Save Policy Configuration",
            command=self.save_settings,
            bg=COLORS["normal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT)

        grid = tk.Frame(self, bg=COLORS["bg_root"])
        grid.pack(fill=tk.BOTH, expand=True, padx=16, pady=4)
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)

        # Left Card: Notification & Alert Preferences
        notif_card = tk.Frame(
            grid,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=16,
            pady=14,
        )
        notif_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8), pady=6)

        tk.Label(
            notif_card,
            text="NOTIFICATION & ALERTING POLICY",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["section"],
        ).pack(anchor=tk.W, pady=(0, 12))

        self.toast_var = tk.BooleanVar(value=bool(self.settings.get("toast_notifications_enabled", True)))
        tk.Checkbutton(
            notif_card,
            text="Enable Native Windows Desktop Notifications",
            variable=self.toast_var,
            bg=COLORS["bg_card"],
            fg=COLORS["text_primary"],
            selectcolor=COLORS["bg_input"],
            activebackground=COLORS["bg_card"],
            activeforeground=COLORS["accent_cyan"],
            font=FONTS["body_bold"],
        ).pack(anchor=tk.W, pady=4)

        r1 = tk.Frame(notif_card, bg=COLORS["bg_card"])
        r1.pack(fill=tk.X, pady=6)
        tk.Label(
            r1, text="Minimum Toast Severity:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["body_bold"], width=24, anchor=tk.W
        ).pack(side=tk.LEFT)
        self.min_sev_var = tk.StringVar(value=str(self.settings.get("min_toast_severity", "HIGH")))
        ttk.Combobox(
            r1, textvariable=self.min_sev_var, values=("CRITICAL", "HIGH", "MEDIUM"), state="readonly", width=16
        ).pack(side=tk.LEFT)

        r2 = tk.Frame(notif_card, bg=COLORS["bg_card"])
        r2.pack(fill=tk.X, pady=6)
        tk.Label(
            r2, text="Deduplication Cooldown (s):", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["body_bold"], width=24, anchor=tk.W
        ).pack(side=tk.LEFT)
        self.cooldown_var = tk.StringVar(value=str(self.settings.get("notification_cooldown_sec", 30)))
        tk.Entry(
            r2, textvariable=self.cooldown_var, font=FONTS["mono"], bg=COLORS["bg_input"], fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"], relief=tk.FLAT, highlightbackground=COLORS["border"], highlightthickness=1, width=18
        ).pack(side=tk.LEFT, ipady=3)

        # Right Card: Detection Engine Thresholds
        det_card = tk.Frame(
            grid,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=16,
            pady=14,
        )
        det_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0), pady=6)

        tk.Label(
            det_card,
            text="DETECTION ENGINE THRESHOLDS",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_teal"],
            font=FONTS["section"],
        ).pack(anchor=tk.W, pady=(0, 12))

        d1 = tk.Frame(det_card, bg=COLORS["bg_card"])
        d1.pack(fill=tk.X, pady=6)
        tk.Label(
            d1, text="Port Scan SYN Threshold:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["body_bold"], width=24, anchor=tk.W
        ).pack(side=tk.LEFT)
        self.ps_thresh_var = tk.StringVar(value=str(self.settings.get("port_scan_threshold", 10)))
        tk.Entry(
            d1, textvariable=self.ps_thresh_var, font=FONTS["mono"], bg=COLORS["bg_input"], fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"], relief=tk.FLAT, highlightbackground=COLORS["border"], highlightthickness=1, width=18
        ).pack(side=tk.LEFT, ipady=3)

        d2 = tk.Frame(det_card, bg=COLORS["bg_card"])
        d2.pack(fill=tk.X, pady=6)
        tk.Label(
            d2, text="Packet Z-Score Threshold:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["body_bold"], width=24, anchor=tk.W
        ).pack(side=tk.LEFT)
        self.z_thresh_var = tk.StringVar(value=str(self.settings.get("ml_zscore_threshold", 3.5)))
        tk.Entry(
            d2, textvariable=self.z_thresh_var, font=FONTS["mono"], bg=COLORS["bg_input"], fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"], relief=tk.FLAT, highlightbackground=COLORS["border"], highlightthickness=1, width=18
        ).pack(side=tk.LEFT, ipady=3)

        # Bottom Card: SQLite Database & Migration Diagnostics
        db_card = tk.Frame(
            grid,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=16,
            pady=14,
        )
        db_card.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=6)

        tk.Label(
            db_card,
            text="SQLITE DATABASE & HISTORICAL STORAGE DIAGNOSTICS",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["section"],
        ).pack(anchor=tk.W, pady=(0, 8))

        self.db_status_var = tk.StringVar(value="Checking SQLite WAL database...")
        tk.Label(
            db_card,
            textvariable=self.db_status_var,
            bg=COLORS["bg_input"],
            fg=COLORS["text_primary"],
            font=FONTS["mono"],
            anchor=tk.W,
            padx=12,
            pady=10,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        ).pack(fill=tk.X, pady=(0, 10))

        btn_row = tk.Frame(db_card, bg=COLORS["bg_card"])
        btn_row.pack(anchor=tk.W)

        tk.Button(
            btn_row,
            text="Verify SQLite Integrity",
            command=self.refresh_db_diagnostics,
            bg=COLORS["accent_blue"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=(0, 8))

        tk.Button(
            btn_row,
            text="Re-Run JSON Import (Idempotent)",
            command=self._run_migration,
            bg=COLORS["bg_sidebar"],
            fg=COLORS["accent_cyan"],
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT)

        self.refresh_db_diagnostics()

    def refresh_db_diagnostics(self):
        db = get_db()
        integ = db.verify_integrity()
        counts = integ["db_counts"]
        self.db_status_var.set(
            f"DB Path: {db.db_path} | Schema: v{db.get_schema_version()} | PRAGMA integrity_check: {integ['sqlite_integrity'].upper()} | "
            f"Alerts: {counts['security']} | DNS: {counts['dns']} | Protocols: {counts['protocols']} | "
            f"Device History: {counts['device_history']} | Audit Logs: {counts['audit_logs']}"
        )

    def _run_migration(self):
        res = get_db().migrate_json_to_sqlite()
        self.refresh_db_diagnostics()
        messagebox.showinfo("Migration Complete", f"Imported new records: {res['inserted']}")

    def save_settings(self):
        try:
            payload = {
                "toast_notifications_enabled": bool(self.toast_var.get()),
                "min_toast_severity": self.min_sev_var.get(),
                "notification_cooldown_sec": max(5, int(self.cooldown_var.get())),
                "port_scan_threshold": max(3, int(self.ps_thresh_var.get())),
                "ml_zscore_threshold": max(1.5, float(self.z_thresh_var.get())),
                "auto_discovery_interval_sec": 60,
            }
            _write_json(APP_CONFIG_FILE, payload)
            get_db().insert_audit_log(
                "SETTINGS_CHANGE",
                "config/app_config.json",
                "SUCCESS",
                f"Updated policy: min_sev={payload['min_toast_severity']}, cooldown={payload['notification_cooldown_sec']}s",
            )
            messagebox.showinfo("Settings Saved", "Policy configuration saved to config/app_config.json.")
        except ValueError:
            messagebox.showerror("Validation Error", "Numeric thresholds must be valid numbers.")
