"""
Home-NIDS v3.0 - Workspace D: SYSTEM & ROUTER (Stage C)
=======================================================
Consolidates:
1. Default Gateway & Router Telemetry Inspector + Safe Read-Only Mode.
2. In-App Notification Center + Native Windows 10/11 Desktop Toast Test & Deep-Link Navigation.
3. Immutable Security Audit Log (`audit_logs` in SQLite with automatic credential redaction).
4. Application Policy Settings (`config/app_config.json`), SQLite WAL Diagnostics, and
   One-Click Compliance Report Exporters (HTML, JSON, CSV).
"""

import os
from typing import Any, Callable, Dict, List, Optional

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from src.core.notification_manager import APP_CONFIG_FILE, get_notification_manager
from src.models.database import get_db
from src.models.storage import _read_json, _write_json

from ..bridge import BackendBridge
from ..theme import PALETTE, severity_color


class _ToastTestWorker(QThread):
    """Dispatches a forced native Windows toast off the UI thread and reports delivery status."""

    toast_finished = Signal(dict)

    def __init__(self, target_ip: str, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.target_ip = target_ip

    def run(self):
        # run the toast test in a QThread so PowerShell/tray doesn't block the UI
        res = get_notification_manager().send_toast(
            title="Home-NIDS v3.2 OS Toast Verification",
            message="Native Windows desktop alert delivery verified (forced test).",
            severity="HIGH",
            category="SYSTEM_TEST",
            target_ip=self.target_ip,
            force=True,
            wait_for_delivery=True,
            record_in_db=True,
        )
        self.toast_finished.emit(res)


class SystemWorkspace(QWidget):
    """Workspace D: Gateway/Router Inspector, Notification Center, Audit Log, and Policy Settings."""

    def __init__(
        self,
        bridge: BackendBridge,
        on_navigate_target: Optional[Callable[[str, str], None]] = None,
        parent: Optional[QWidget] = None,
    ):
        super().__init__(parent)
        self.bridge = bridge
        self.on_navigate_target = on_navigate_target
        self._notif_rows: List[Dict[str, Any]] = []
        self._last_db_ver = -1
        self._toast_worker: Optional[_ToastTestWorker] = None

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 12, 16, 12)
        root.setSpacing(10)

        main_split = QSplitter(Qt.Orientation.Horizontal)

        # ------------------------------------------------------------------
        # Left Master Area: 4 Consolidated System Sub-Tabs
        # ------------------------------------------------------------------
        self.tabs = QTabWidget()

        # Tab 1: Gateway & Router Telemetry
        gw_tab = QWidget()
        gw_vbox = QVBoxLayout(gw_tab)
        gw_vbox.setContentsMargins(10, 10, 10, 10)
        gw_vbox.setSpacing(8)

        gw_top = QHBoxLayout()
        gw_title = QLabel("Default Gateway & Router Telemetry")
        gw_title.setStyleSheet(f"font-size: 13px; font-weight: 600; color: {PALETTE['text_primary']};")
        gw_top.addWidget(gw_title)
        gw_top.addStretch(1)
        probe_btn = QPushButton("Probe Gateway Now")
        probe_btn.setProperty("class", "primary_btn")
        probe_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        probe_btn.clicked.connect(self.bridge.trigger_router_probe)
        gw_top.addWidget(probe_btn)
        gw_vbox.addLayout(gw_top)

        self.router_table = QTableWidget(0, 3)
        self.router_table.setHorizontalHeaderLabels(["Telemetry Field", "Observed Value", "Security & Firmware Notes"])
        self.router_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.router_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.router_table.verticalHeader().setVisible(False)
        self.router_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.router_table.setColumnWidth(0, 185)
        self.router_table.setColumnWidth(1, 230)
        gw_vbox.addWidget(self.router_table, stretch=1)
        self.tabs.addTab(gw_tab, "Gateway && Router Inspector")

        # Tab 2: In-App Notification Center & Windows Toast
        notif_tab = QWidget()
        nt_vbox = QVBoxLayout(notif_tab)
        nt_vbox.setContentsMargins(10, 10, 10, 10)
        nt_vbox.setSpacing(8)

        nt_bar = QHBoxLayout()
        nt_bar.addWidget(QLabel("Filter:"))
        self.notif_filter = QComboBox()
        self.notif_filter.addItems(["ALL", "UNREAD ONLY", "CRITICAL", "HIGH", "MEDIUM"])
        self.notif_filter.currentTextChanged.connect(lambda _: self.refresh_notifications())
        nt_bar.addWidget(self.notif_filter)

        btn_mark_read = QPushButton("Mark Selected Read")
        btn_mark_read.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_mark_read.clicked.connect(self._mark_selected_notification_read)
        nt_bar.addWidget(btn_mark_read)

        btn_mark_all = QPushButton("Mark All Read")
        btn_mark_all.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_mark_all.clicked.connect(self._mark_all_notifications_read)
        nt_bar.addWidget(btn_mark_all)

        btn_open_target = QPushButton("Investigate Target")
        btn_open_target.setProperty("class", "primary_btn")
        btn_open_target.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_open_target.clicked.connect(self._open_selected_notification_target)
        nt_bar.addWidget(btn_open_target)

        self.btn_test_toast = QPushButton("Test Windows Alert (OS Toast)")
        self.btn_test_toast.setProperty("class", "primary_btn")
        self.btn_test_toast.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_test_toast.clicked.connect(self._send_test_toast)
        nt_bar.addWidget(self.btn_test_toast)

        btn_clear_notif = QPushButton("Clear")
        btn_clear_notif.setProperty("class", "danger_btn")
        btn_clear_notif.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_clear_notif.clicked.connect(self._clear_notifications)
        nt_bar.addWidget(btn_clear_notif)
        nt_bar.addStretch(1)
        nt_vbox.addLayout(nt_bar)

        self.toast_status_lbl = QLabel("OS Toast Status: Ready (click 'Test Windows Alert (OS Toast)' to verify).")
        self.toast_status_lbl.setWordWrap(True)
        self.toast_status_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['text_secondary']}; font-family: Consolas, monospace;"
        )
        nt_vbox.addWidget(self.toast_status_lbl)

        self.notif_table = QTableWidget(0, 7)
        self.notif_table.setHorizontalHeaderLabels(
            ["ID", "Timestamp", "State", "Severity", "Category", "Target IP", "Title & Message"]
        )
        self.notif_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.notif_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.notif_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.notif_table.verticalHeader().setVisible(False)
        self.notif_table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.notif_table.setColumnWidth(0, 48)
        self.notif_table.setColumnWidth(1, 134)
        self.notif_table.setColumnWidth(2, 68)
        self.notif_table.setColumnWidth(3, 74)
        self.notif_table.setColumnWidth(4, 120)
        self.notif_table.setColumnWidth(5, 110)
        self.notif_table.cellDoubleClicked.connect(lambda _r, _c: self._open_selected_notification_target())
        nt_vbox.addWidget(self.notif_table, stretch=1)
        self.tabs.addTab(notif_tab, "Notification Center")

        # Tab 3: Immutable Security Audit Log
        audit_tab = QWidget()
        au_vbox = QVBoxLayout(audit_tab)
        au_vbox.setContentsMargins(10, 10, 10, 10)
        au_vbox.setSpacing(8)

        au_bar = QHBoxLayout()
        au_bar.addWidget(QLabel("Action Type:"))
        self.audit_filter = QComboBox()
        self.audit_filter.addItems(
            [
                "ALL",
                "CAPTURE_CONTROL",
                "DEVICE_TRUST",
                "QUARANTINE",
                "UNQUARANTINE",
                "ROUTER_CONFIG",
                "ROUTER_AUTH",
                "ASSET_REGISTRY",
                "NOTIFICATION_ACK",
                "SETTINGS_UPDATE",
                "REPORT_EXPORT",
            ]
        )
        self.audit_filter.currentTextChanged.connect(lambda _: self.refresh_audit_log())
        au_bar.addWidget(self.audit_filter)

        ref_au_btn = QPushButton("Refresh Audit Trail")
        ref_au_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        ref_au_btn.clicked.connect(self.refresh_audit_log)
        au_bar.addWidget(ref_au_btn)
        au_bar.addStretch(1)
        au_vbox.addLayout(au_bar)

        self.audit_table = QTableWidget(0, 7)
        self.audit_table.setHorizontalHeaderLabels(
            ["ID", "Timestamp", "Action Type", "Target", "Result", "SHA-256 Chain", "Credential-Redacted Details"]
        )
        self.audit_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.audit_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.audit_table.verticalHeader().setVisible(False)
        self.audit_table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.audit_table.setColumnWidth(0, 46)
        self.audit_table.setColumnWidth(1, 130)
        self.audit_table.setColumnWidth(2, 122)
        self.audit_table.setColumnWidth(3, 135)
        self.audit_table.setColumnWidth(4, 76)
        self.audit_table.setColumnWidth(5, 110)
        au_vbox.addWidget(self.audit_table, stretch=1)
        self.tabs.addTab(audit_tab, "Security Audit Log")

        # Tab 4: SQLite WAL Diagnostics & Compliance Report Export
        diag_tab = QWidget()
        dg_vbox = QVBoxLayout(diag_tab)
        dg_vbox.setContentsMargins(10, 10, 10, 10)
        dg_vbox.setSpacing(8)

        dg_btns = QHBoxLayout()
        btn_verify_db = QPushButton("Verify SQLite && Audit Chain")
        btn_verify_db.setProperty("class", "primary_btn")
        btn_verify_db.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_verify_db.clicked.connect(self.refresh_db_diagnostics)
        dg_btns.addWidget(btn_verify_db)

        btn_mig_db = QPushButton("Sync JSON -> SQLite")
        btn_mig_db.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_mig_db.clicked.connect(self._handle_migrate_json_to_sqlite)
        dg_btns.addWidget(btn_mig_db)

        dg_btns.addWidget(QLabel("Period:"))
        self.report_period_combo = QComboBox()
        self.report_period_combo.addItems(["all", "daily", "weekly"])
        dg_btns.addWidget(self.report_period_combo)

        btn_exp_pdf = QPushButton("Export PDF")
        btn_exp_pdf.setProperty("class", "primary_btn")
        btn_exp_pdf.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_exp_pdf.clicked.connect(lambda: self._export_report("pdf"))
        dg_btns.addWidget(btn_exp_pdf)

        btn_exp_html = QPushButton("Export HTML")
        btn_exp_html.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_exp_html.clicked.connect(lambda: self._export_report("html"))
        dg_btns.addWidget(btn_exp_html)

        btn_exp_json = QPushButton("Export JSON")
        btn_exp_json.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_exp_json.clicked.connect(lambda: self._export_report("json"))
        dg_btns.addWidget(btn_exp_json)

        btn_exp_csv = QPushButton("Export CSV")
        btn_exp_csv.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_exp_csv.clicked.connect(lambda: self._export_report("csv"))
        dg_btns.addWidget(btn_exp_csv)
        dg_btns.addStretch(1)
        dg_vbox.addLayout(dg_btns)

        self.diag_box = QPlainTextEdit()
        self.diag_box.setReadOnly(True)
        dg_vbox.addWidget(self.diag_box, stretch=1)
        self.tabs.addTab(diag_tab, "SQLite WAL && Compliance Export")

        # ------------------------------------------------------------------
        # Right Detail Inspector Drawer: Router Auth & Policy Settings
        # ------------------------------------------------------------------
        right_drawer = QFrame()
        right_drawer.setProperty("class", "surface_panel")
        rd_vbox = QVBoxLayout(right_drawer)
        rd_vbox.setContentsMargins(14, 10, 14, 10)
        rd_vbox.setSpacing(10)

        # Section 1: Router Integration & Safe Session Verification
        r_hdr = QLabel("1. Gateway Integration & Safe Session Check")
        r_hdr.setStyleSheet(f"font-size: 13px; font-weight: 600; color: {PALETTE['text_primary']};")
        rd_vbox.addWidget(r_hdr)

        r_form = QFormLayout()
        r_form.setSpacing(6)
        self.api_type_combo = QComboBox()
        self.api_type_combo.addItems(["none", "openwrt_luci", "custom_rest"])
        self.api_url_edit = QLineEdit()
        self.api_url_edit.setPlaceholderText("http://192.168.1.1")
        self.router_user_edit = QLineEdit()
        self.router_user_edit.setPlaceholderText("root / telecomadmin / admin")
        self.router_pass_edit = QLineEdit()
        self.router_pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.router_pass_edit.setPlaceholderText("Password (Redacted in Audit Logs)")

        r_form.addRow("Adapter Family:", self.api_type_combo)
        r_form.addRow("Gateway URL:", self.api_url_edit)
        r_form.addRow("Username:", self.router_user_edit)
        r_form.addRow("Password:", self.router_pass_edit)
        rd_vbox.addLayout(r_form)

        r_btns = QHBoxLayout()
        btn_save_router = QPushButton("Save Integration")
        btn_save_router.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_save_router.clicked.connect(self._handle_save_router_config)
        r_btns.addWidget(btn_save_router)

        btn_auth_router = QPushButton("Verify Session (Lockout Guard)")
        btn_auth_router.setProperty("class", "primary_btn")
        btn_auth_router.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_auth_router.clicked.connect(self._handle_verify_router_session)
        r_btns.addWidget(btn_auth_router)
        rd_vbox.addLayout(r_btns)

        # Section 2: Application & Notification Policy Settings
        p_hdr = QLabel("2. Notification & Detection Policy (app_config.json)")
        p_hdr.setStyleSheet(f"font-size: 13px; font-weight: 600; color: {PALETTE['text_primary']};")
        rd_vbox.addWidget(p_hdr)

        self.chk_toasts = QCheckBox("Enable Native Windows 10/11 Desktop Toasts")
        rd_vbox.addWidget(self.chk_toasts)

        self.chk_sim_toasts = QCheckBox("Allow Notifications for Simulated Test Events")
        rd_vbox.addWidget(self.chk_sim_toasts)

        self.chk_ext_geoip = QCheckBox("Enable External GeoIP Lookups (ip-api.com)")
        rd_vbox.addWidget(self.chk_ext_geoip)

        self.chk_ext_ti = QCheckBox("Enable External Threat Intel (AbuseIPDB v2)")
        rd_vbox.addWidget(self.chk_ext_ti)

        p_form = QFormLayout()
        p_form.setSpacing(6)
        self.abuseipdb_key_edit = QLineEdit()
        self.abuseipdb_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.abuseipdb_key_edit.setPlaceholderText("Optional AbuseIPDB API Key (kept local)")
        self.min_sev_combo = QComboBox()
        self.min_sev_combo.addItems(["CRITICAL", "HIGH", "MEDIUM"])
        self.cooldown_spin = QSpinBox()
        self.cooldown_spin.setRange(5, 600)
        self.cooldown_spin.setSuffix(" sec")
        self.port_scan_spin = QSpinBox()
        self.port_scan_spin.setRange(5, 100)
        self.port_scan_spin.setValue(10)
        self.surge_mb_spin = QSpinBox()
        self.surge_mb_spin.setRange(5, 500)
        self.surge_mb_spin.setValue(50)
        self.surge_mb_spin.setSuffix(" MB")

        p_form.addRow("AbuseIPDB API Key:", self.abuseipdb_key_edit)
        p_form.addRow("Min Toast Severity:", self.min_sev_combo)
        p_form.addRow("Dedup Cooldown:", self.cooldown_spin)
        p_form.addRow("Port Scan Ports (10s):", self.port_scan_spin)
        p_form.addRow("Traffic Surge (10s):", self.surge_mb_spin)
        rd_vbox.addLayout(p_form)

        p_btns = QHBoxLayout()
        btn_save_policy = QPushButton("Save Policy Configuration")
        btn_save_policy.setProperty("class", "primary_btn")
        btn_save_policy.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_save_policy.clicked.connect(self._handle_save_policy)
        p_btns.addWidget(btn_save_policy)

        self.btn_drawer_test_toast = QPushButton("Test Windows Alert (OS Toast)")
        self.btn_drawer_test_toast.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_drawer_test_toast.clicked.connect(self._send_test_toast)
        p_btns.addWidget(self.btn_drawer_test_toast)
        rd_vbox.addLayout(p_btns)

        self.sys_feedback_lbl = QLabel("")
        self.sys_feedback_lbl.setWordWrap(True)
        self.sys_feedback_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['accent']}; font-family: Consolas, monospace;"
        )
        rd_vbox.addWidget(self.sys_feedback_lbl)
        rd_vbox.addStretch(1)

        main_split.addWidget(self.tabs)
        main_split.addWidget(right_drawer)
        main_split.setStretchFactor(0, 66)
        main_split.setStretchFactor(1, 34)
        root.addWidget(main_split, stretch=1)

        self.bridge.router_updated.connect(lambda _: self.refresh_router_telemetry())
        self.bridge.startup_maintenance_completed.connect(lambda _: self._on_startup_diagnostics_ready())
        self.tabs.currentChanged.connect(self._on_tab_changed)
        self._load_policy_settings()
        self.refresh_router_telemetry()
        self.refresh_notifications()
        self.refresh_audit_log()
        self._on_startup_diagnostics_ready()

    def _on_tab_changed(self, index: int):
        if index == 3:
            self.refresh_db_diagnostics()

    def _on_startup_diagnostics_ready(self):
        info = self.bridge.startup_diagnostics
        if info and info.get("audit_chain"):
            chain = info["audit_chain"]
            ok = chain.get("valid", True)
            cnt = chain.get("checked_entries", 0)
            self.diag_box.setPlainText(
                f"Background Startup Verification Complete ({info.get('elapsed_ms', 0.0)}ms)\n"
                f"Audit SHA-256 Chain : {'VERIFIED INTACT' if ok else 'TAMPER DETECTED'} ({cnt} entries)\n"
                f"Scapy Interfaces    : {len(info.get('interfaces', []))}\n\n"
                "Click 'Verify SQLite & Audit Chain' for full table-by-table integrity report."
            )
        elif not self.diag_box.toPlainText():
            self.diag_box.setPlainText("SQLite WAL ready. Open this tab or click 'Verify SQLite & Audit Chain' for full check.")

    def refresh_all(self):
        self.refresh_router_telemetry()
        self.refresh_notifications()
        self.refresh_audit_log()
        if self.tabs.currentIndex() == 3:
            self.refresh_db_diagnostics()

    def refresh_router_telemetry(self):
        ri = dict(self.bridge.router_manager.router_info)

        gw_ip = ri.get("gateway_ip") or "Not Detected"
        if gw_ip != "Not Detected" and not self.api_url_edit.text():
            self.api_url_edit.setText(f"http://{gw_ip}")

        api_type = ri.get("api_type", "none")
        idx = self.api_type_combo.findText(api_type)
        if idx >= 0:
            self.api_type_combo.setCurrentIndex(idx)

        rows = [
            ("Default Gateway IP", gw_ip, "Detected via OS routing table (0.0.0.0)"),
            ("Gateway MAC Address", str(ri.get("mac", "Unavailable")), "Resolved via ARP table cache"),
            ("Manufacturer (OUI / HTTP)", str(ri.get("manufacturer", "Unknown")), "Verified via OUI & HTTP fingerprint"),
            ("Router / Gateway Model", str(ri.get("model", "Not Detected")), "Extracted from HTTP banner or title"),
            ("Reachability & Latency", str(ri.get("status", "Unknown")), "TCP connect probe to HTTP/HTTPS admin port"),
            ("HTTP Admin Port", str(ri.get("http_admin_port") or "Closed"), "Cleartext port 80 deducts -5 pts in Security Score"),
            ("Adapter Family", str(ri.get("api_type", "none")), "none = Read-Only, openwrt_luci, or custom_rest"),
            (
                "Programmatic Write Support",
                "ENABLED" if ri.get("api_supported") else "DISABLED (READ-ONLY SAFETY MODE)",
                str(ri.get("api_reason", "")),
            ),
        ]

        self.router_table.setRowCount(len(rows))
        for r_idx, (field, val, note) in enumerate(rows):
            it_f = QTableWidgetItem(field)
            it_v = QTableWidgetItem(val)
            if "VERIFIED" in val or "Online" in val or "ENABLED" == val:
                it_v.setForeground(QColor(PALETTE["accent"]))
            elif "DISABLED" in val:
                it_v.setForeground(QColor(PALETTE["medium"]))
            it_n = QTableWidgetItem(note)
            self.router_table.setItem(r_idx, 0, it_f)
            self.router_table.setItem(r_idx, 1, it_v)
            self.router_table.setItem(r_idx, 2, it_n)

    def refresh_notifications(self):
        db = get_db()
        with db._lock:
            conn = db._connect()
            rows = conn.execute("SELECT * FROM notifications ORDER BY id DESC LIMIT 150").fetchall()
            all_notifs = [dict(r) for r in rows]

        f_mode = self.notif_filter.currentText().upper()
        filtered: List[Dict[str, Any]] = []
        for n in all_notifs:
            if f_mode == "UNREAD ONLY" and n.get("is_read"):
                continue
            if f_mode in ("CRITICAL", "HIGH", "MEDIUM") and str(n.get("severity", "")).upper() != f_mode:
                continue
            filtered.append(n)

        self._notif_rows = filtered
        self.notif_table.setRowCount(len(filtered))
        for r_idx, n in enumerate(filtered):
            is_read = bool(n.get("is_read"))
            sev = str(n.get("severity", "LOW")).upper()
            col_hex = severity_color(sev)
            vals = [
                str(n.get("id", "")),
                str(n.get("timestamp", ""))[:19].replace("T", " "),
                "READ" if is_read else "UNREAD",
                sev,
                str(n.get("category", "")),
                str(n.get("target_ip", "-")),
                f"{n.get('title', '')} — {n.get('message', '')}",
            ]
            for c_idx, val in enumerate(vals):
                it = QTableWidgetItem(val)
                if c_idx in (0, 2, 3):
                    it.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if c_idx == 2:
                    it.setForeground(QColor(PALETTE["text_muted"] if is_read else PALETTE["accent"]))
                elif c_idx == 3:
                    it.setForeground(QColor(col_hex))
                self.notif_table.setItem(r_idx, c_idx, it)

    def _mark_selected_notification_read(self):
        row = self.notif_table.currentRow()
        if not (0 <= row < len(self._notif_rows)):
            return
        nid = self._notif_rows[row].get("id")
        db = get_db()
        with db._lock:
            conn = db._connect()
            with conn:
                conn.execute("UPDATE notifications SET is_read = 1 WHERE id = ?", (nid,))
            db._mark_dirty()
        db.insert_audit_log("NOTIFICATION_ACK", f"Notification #{nid}", "SUCCESS", "Marked notification read")
        self.refresh_notifications()

    def _mark_all_notifications_read(self):
        db = get_db()
        with db._lock:
            conn = db._connect()
            with conn:
                conn.execute("UPDATE notifications SET is_read = 1 WHERE is_read = 0")
            db._mark_dirty()
        db.insert_audit_log("NOTIFICATION_ACK", "All Notifications", "SUCCESS", "Marked all notifications read")
        self.refresh_notifications()

    def _clear_notifications(self):
        db = get_db()
        with db._lock:
            conn = db._connect()
            with conn:
                conn.execute("DELETE FROM notifications")
            db._mark_dirty()
        db.insert_audit_log("NOTIFICATION_CLEAR", "notifications", "SUCCESS", "Cleared notification history")
        self.refresh_notifications()

    def _open_selected_notification_target(self):
        row = self.notif_table.currentRow()
        if not (0 <= row < len(self._notif_rows)):
            return
        n = self._notif_rows[row]
        if self.on_navigate_target:
            self.on_navigate_target(str(n.get("category", "")), str(n.get("target_ip", "")))

    def _send_test_toast(self, _checked: bool = False, sync_for_test: bool = False):
        gw_ip = self.bridge.router_manager.router_info.get("gateway_ip") or "192.168.1.1"
        in_headless_suppression = os.environ.get("HOME_NIDS_DISABLE_OS_TOAST") == "1"
        has_tray = get_notification_manager().has_ui_toast_handler()

        # When Qt QSystemTrayIcon is registered (or in test suppression/non-NT),
        # dispatch directly on the GUI thread without blocking.
        if sync_for_test or in_headless_suppression or os.name != "nt" or has_tray:
            res = get_notification_manager().send_toast(
                title="Home-NIDS v3.2 OS Toast Verification",
                message="Native Windows desktop alert delivery verified (forced test).",
                severity="HIGH",
                category="SYSTEM_TEST",
                target_ip=gw_ip,
                force=True,
                wait_for_delivery=True,
                record_in_db=True,
            )
            self._on_test_toast_completed(res, gw_ip)
            return

        if self._toast_worker is not None and self._toast_worker.isRunning():
            return

        self.toast_status_lbl.setText("OS Toast Status: Dispatching native Windows desktop alert...")
        self.toast_status_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['text_secondary']}; font-family: Consolas, monospace;"
        )
        worker = _ToastTestWorker(gw_ip, parent=self)
        worker.toast_finished.connect(lambda res, ip=gw_ip: self._on_test_toast_completed(res, ip))
        self._toast_worker = worker
        worker.start()

    def _on_test_toast_completed(self, res: Dict[str, Any], target_ip: str):
        delivered = bool(res.get("toast_sent", False))
        reason = str(res.get("reason", ""))
        audit_result = "SUCCESS" if delivered else "BLOCKED"
        get_db().insert_audit_log(
            "NOTIFICATION_TEST",
            target_ip,
            audit_result,
            f"[TEST NOTIFICATION] Windows OS Toast forced test (toast_sent={delivered}): {reason}",
        )
        if delivered:
            status_txt = f"OS Toast Status: SUCCEEDED — {reason} (Notification ID #{res.get('notification_id')})"
            col = PALETTE["accent"]
        else:
            status_txt = f"OS Toast Status: BLOCKED/DISABLED — {reason} (In-App ID #{res.get('notification_id')})"
            col = PALETTE["medium"]

        self.toast_status_lbl.setText(status_txt)
        self.toast_status_lbl.setStyleSheet(f"font-size: 11px; color: {col}; font-family: Consolas, monospace;")
        self.sys_feedback_lbl.setText(status_txt)
        self.refresh_notifications()
        self.refresh_audit_log()

    def refresh_audit_log(self):
        rows = get_db().query_audit_logs(limit=200)
        af = self.audit_filter.currentText().upper()
        if af != "ALL":
            rows = [r for r in rows if str(r.get("action_type", "")).upper() == af]

        self.audit_table.setRowCount(len(rows))
        for r_idx, r in enumerate(rows):
            res_str = str(r.get("result", "SUCCESS")).upper()
            eh = str(r.get("entry_hash", ""))
            short_hash = f"{eh[:12]}..." if len(eh) > 12 else (eh or "GENESIS")
            vals = [
                str(r.get("id", "")),
                str(r.get("timestamp", ""))[:19].replace("T", " "),
                str(r.get("action_type", "")),
                str(r.get("target", "")),
                res_str,
                short_hash,
                str(r.get("details", "")),
            ]
            for c_idx, val in enumerate(vals):
                it = QTableWidgetItem(val)
                if c_idx in (0, 2, 4, 5):
                    it.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if c_idx == 4:
                    if res_str == "SUCCESS":
                        it.setForeground(QColor(PALETTE["accent"]))
                    elif res_str in ("DENIED", "FAILED"):
                        it.setForeground(QColor(PALETTE["critical"]))
                    else:
                        it.setForeground(QColor(PALETTE["medium"]))
                elif c_idx == 5:
                    it.setForeground(QColor(PALETTE["text_secondary"]))
                    it.setToolTip(f"Prev: {r.get('prev_hash', '')}\nEntry: {eh}")
                self.audit_table.setItem(r_idx, c_idx, it)

    def refresh_db_diagnostics(self):
        info = get_db().verify_integrity()
        counts = info.get("table_counts", {})
        chain_ok = info.get("audit_chain_valid", True)
        chain_cnt = info.get("audit_chain_checked", 0)
        head_hash = str(info.get("audit_head_hash", ""))[:24]
        report = (
            f"SQLite Database Path : {info.get('db_path')}\n"
            f"PRAGMA integrity_chk : {info.get('integrity_check')} (Valid: {info.get('ok')})\n"
            f"Schema Version       : v{info.get('schema_version')}\n"
            f"Audit SHA-256 Chain  : {'VERIFIED INTACT' if chain_ok else 'TAMPER DETECTED'} "
            f"({chain_cnt} chained entries, Head={head_hash}...)\n\n"
            f"Historical Table Record Counts:\n"
            f"  - security_alerts        : {counts.get('security_alerts', 0):,}\n"
            f"  - suppressed_rules (FP)  : {counts.get('suppressed_rules', 0):,}\n"
            f"  - dns_queries            : {counts.get('dns_queries', 0):,}\n"
            f"  - protocol_events        : {counts.get('protocol_events', 0):,}\n"
            f"  - device_history         : {counts.get('device_history', 0):,}\n"
            f"  - device_traffic_history : {counts.get('device_traffic_history', 0):,}\n"
            f"  - notifications          : {counts.get('notifications', 0):,}\n"
            f"  - audit_logs             : {counts.get('audit_logs', 0):,}\n"
            f"  - analytics_history      : {counts.get('analytics_history', 0):,}\n"
        )
        self.diag_box.setPlainText(report)

    def _handle_migrate_json_to_sqlite(self):
        res = get_db().migrate_json_to_sqlite()
        self.refresh_db_diagnostics()
        self.diag_box.appendPlainText(f"\n[MIGRATION] JSON -> SQLite Sync Result: {res}")
        self.sys_feedback_lbl.setText("Verified idempotent JSON -> SQLite migration.")

    def _export_report(self, fmt: str):
        period = self.report_period_combo.currentText() if hasattr(self, "report_period_combo") else "all"
        try:
            if fmt == "pdf":
                path = self.bridge.exporter.export_pdf(period=period)
            elif fmt == "html":
                path = self.bridge.exporter.export_html(period=period)
            elif fmt == "json":
                path = self.bridge.exporter.export_json(period=period)
            else:
                path = self.bridge.exporter.export_csv(period=period)
            get_db().insert_audit_log(
                "REPORT_EXPORT", path, "SUCCESS", f"Exported {fmt.upper()} assessment report (period={period})"
            )
            rel_path = os.path.relpath(path, self.bridge.exporter.output_dir).replace("\\", "/")
            self.sys_feedback_lbl.setText(f"Exported {fmt.upper()} ({period}) -> reports/{rel_path}")
            self.diag_box.appendPlainText(f"\n[EXPORT] Saved {fmt.upper()} ({period}) report to: {path}")
            self.refresh_audit_log()
        except Exception as exc:
            self.sys_feedback_lbl.setText(f"Export failed: {exc}")

    def _handle_save_router_config(self):
        res = self.bridge.router_manager.configure_integration(
            api_type=self.api_type_combo.currentText(),
            api_url=self.api_url_edit.text(),
            username=self.router_user_edit.text(),
        )
        self.sys_feedback_lbl.setText(
            "Saved gateway integration config." if res.get("ok") else res.get("message", "Error")
        )
        self.refresh_router_telemetry()
        self.refresh_audit_log()

    def _handle_verify_router_session(self):
        user = self.router_user_edit.text().strip()
        pwd = self.router_pass_edit.text()
        res = self.bridge.router_manager.authenticate(user, pwd)
        self.sys_feedback_lbl.setText(res.get("message", "Session check finished."))
        self.refresh_router_telemetry()
        self.refresh_audit_log()

    def _load_policy_settings(self):
        prefs = _read_json(APP_CONFIG_FILE, {})
        if not isinstance(prefs, dict):
            prefs = {}
        self.chk_toasts.setChecked(bool(prefs.get("toast_notifications_enabled", True)))
        self.chk_sim_toasts.setChecked(bool(prefs.get("notify_on_simulated", False)))
        self.chk_ext_geoip.setChecked(bool(prefs.get("external_geoip_enabled", True)))
        self.chk_ext_ti.setChecked(bool(prefs.get("external_threat_intel_enabled", False)))
        self.abuseipdb_key_edit.setText(str(prefs.get("abuseipdb_api_key", "") or ""))
        min_sev = str(prefs.get("min_toast_severity", "HIGH")).upper()
        idx = self.min_sev_combo.findText(min_sev)
        if idx >= 0:
            self.min_sev_combo.setCurrentIndex(idx)
        self.cooldown_spin.setValue(int(prefs.get("notification_cooldown_sec", 30)))
        self.port_scan_spin.setValue(int(prefs.get("port_scan_threshold", 10)))
        self.surge_mb_spin.setValue(int(prefs.get("traffic_surge_mb", 50)))

    def _handle_save_policy(self):
        existing = _read_json(APP_CONFIG_FILE, {})
        payload = dict(existing) if isinstance(existing, dict) else {}
        payload.update({
            "toast_notifications_enabled": self.chk_toasts.isChecked(),
            "notify_on_simulated": self.chk_sim_toasts.isChecked(),
            "external_geoip_enabled": self.chk_ext_geoip.isChecked(),
            "external_threat_intel_enabled": self.chk_ext_ti.isChecked(),
            "abuseipdb_api_key": self.abuseipdb_key_edit.text().strip(),
            "min_toast_severity": self.min_sev_combo.currentText(),
            "notification_cooldown_sec": self.cooldown_spin.value(),
            "port_scan_threshold": self.port_scan_spin.value(),
            "traffic_surge_mb": self.surge_mb_spin.value(),
        })
        payload.setdefault("access_violation_ports", [22, 23, 80, 8080, 445, 3389])
        _write_json(APP_CONFIG_FILE, payload)
        get_db().insert_audit_log(
            "SETTINGS_UPDATE",
            "config/app_config.json",
            "SUCCESS",
            (
                f"Updated policy: min_sev={payload['min_toast_severity']}, "
                f"cooldown={payload['notification_cooldown_sec']}s, "
                f"ext_ti={payload['external_threat_intel_enabled']}"
            ),
        )
        self.sys_feedback_lbl.setText("Saved policy settings to config/app_config.json.")
        self.refresh_audit_log()

    def update_telemetry(self, payload: Dict[str, Any]):
        db_ver = int(payload.get("db_summary", {}).get("version", 0))
        if db_ver != self._last_db_ver:
            self._last_db_ver = db_ver
            self.refresh_notifications()
            self.refresh_audit_log()
