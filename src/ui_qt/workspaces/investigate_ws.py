"""
Home-NIDS v3.1 - Workspace B: INVESTIGATE (Phase 2 Case Management & Allowlisting)
==================================================================================
Consolidates:
- Chronological Multi-Lane Attack Timeline (`AttackTimelineWidget`) with real vs
  simulated visual distinction and click-to-inspect.
- Multi-criteria Forensic Filter Bar (Severity, Classification, Origin REAL/SIMULATED,
  Case Status OPEN/INVESTIGATING/RESOLVED/FALSE_POSITIVE, Free-text query, Refresh, Clear).
- Master-Detail Forensic Workbench:
  - Left Master: Indexed SQLite paginated alert table (with Status column) + bottom tabs for:
    1) Defensible 5-Minute Correlated Incidents (`correlate_incidents()`)
    2) Deep Packet Inspection & GeoIP Telemetry (`DNS`, `HTTP`, `FTP` from SQLite)
    3) Suppressed False-Positive Rules (`suppressed_rules` allowlist management)
  - Right Detail Drawer: 10-Point Explainable Detection Evidence & Recommended Playbook
    (`explain_alert()`), plus Incident Case Status (`OPEN`, `INVESTIGATING`, `RESOLVED`,
    `FALSE_POSITIVE`), Analyst Notes persistence, and False-Positive Rule Suppression.
"""

from typing import Any, Callable, Dict, List, Optional, Tuple

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from src.core.alert_explainer import correlate_incidents, explain_alert
from src.core.ip_geolocation import IPGeolocationService
from src.models.database import get_db
from src.models.storage import clear_security_alerts

from ..bridge import BackendBridge
from ..theme import PALETTE, severity_color
from ..widgets.charts import AttackTimelineWidget


class InvestigateWorkspace(QWidget):
    """Workspace B: Attack Timeline, Alert Forensics, Case Management, and Protocol DPI."""

    def __init__(
        self,
        bridge: BackendBridge,
        on_inspect_host_in_network: Optional[Callable[[str], None]] = None,
        parent: Optional[QWidget] = None,
    ):
        super().__init__(parent)
        self.bridge = bridge
        self.on_inspect_host_in_network = on_inspect_host_in_network
        self.geo_service = IPGeolocationService()

        # pagination state for the SQLite alerts table
        self.current_page = 1
        self.total_pages = 1
        self._page_items: List[Dict[str, Any]] = []
        self._correlated_incidents: List[Dict[str, Any]] = []
        self._suppressed_rules: List[Dict[str, Any]] = []
        self._current_alert: Optional[Dict[str, Any]] = None
        self._last_db_ver = -1

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 12, 16, 12)
        root.setSpacing(10)

        # ------------------------------------------------------------------
        # 1. Forensic Filter & Action Bar
        # ------------------------------------------------------------------
        filter_bar = QFrame()
        filter_bar.setProperty("class", "surface_panel")
        fb_hbox = QHBoxLayout(filter_bar)
        fb_hbox.setContentsMargins(12, 8, 12, 8)
        fb_hbox.setSpacing(8)

        fb_hbox.addWidget(QLabel("Severity:"))
        self.sev_combo = QComboBox()
        self.sev_combo.addItems(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
        self.sev_combo.currentTextChanged.connect(lambda _: self._reset_and_refresh())
        fb_hbox.addWidget(self.sev_combo)

        fb_hbox.addWidget(QLabel("Status:"))
        self.status_filter_combo = QComboBox()
        self.status_filter_combo.addItems(["ALL", "OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"])
        self.status_filter_combo.currentTextChanged.connect(lambda _: self._reset_and_refresh())
        fb_hbox.addWidget(self.status_filter_combo)

        fb_hbox.addWidget(QLabel("Class:"))
        self.cls_combo = QComboBox()
        self.cls_combo.addItems(["ALL", "CONFIRMED_THREAT", "SUSPICIOUS_ACTIVITY", "SIMULATED_EVENT"])
        self.cls_combo.currentTextChanged.connect(lambda _: self._reset_and_refresh())
        fb_hbox.addWidget(self.cls_combo)

        fb_hbox.addWidget(QLabel("Origin:"))
        self.origin_combo = QComboBox()
        self.origin_combo.addItems(["ALL", "REAL", "SIMULATED"])
        self.origin_combo.currentTextChanged.connect(lambda _: self._reset_and_refresh())
        fb_hbox.addWidget(self.origin_combo)

        fb_hbox.addWidget(QLabel("Query:"))
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Filter by IP, alert type, protocol, or evidence...")
        self.search_input.returnPressed.connect(self._reset_and_refresh)
        fb_hbox.addWidget(self.search_input, stretch=1)

        exec_btn = QPushButton("Filter")
        exec_btn.setProperty("class", "primary_btn")
        exec_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        exec_btn.clicked.connect(self._reset_and_refresh)
        fb_hbox.addWidget(exec_btn)

        reset_btn = QPushButton("Reset")
        reset_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        reset_btn.clicked.connect(self._clear_filters)
        fb_hbox.addWidget(reset_btn)

        clear_btn = QPushButton("Clear Alerts")
        clear_btn.setProperty("class", "danger_btn")
        clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        clear_btn.clicked.connect(self._handle_clear_alerts)
        fb_hbox.addWidget(clear_btn)

        root.addWidget(filter_bar)

        # ------------------------------------------------------------------
        # 2. Chronological Multi-Lane Attack Timeline
        # ------------------------------------------------------------------
        tl_panel = QFrame()
        tl_panel.setProperty("class", "surface_panel")
        tl_vbox = QVBoxLayout(tl_panel)
        tl_vbox.setContentsMargins(12, 8, 12, 8)
        tl_vbox.setSpacing(4)

        tl_top = QHBoxLayout()
        tl_hdr = QLabel("Chronological Attack Timeline (Multi-Lane Severity & Real vs Simulated Separation)")
        tl_hdr.setStyleSheet(f"font-size: 12px; font-weight: 600; color: {PALETTE['text_primary']};")
        tl_top.addWidget(tl_hdr)
        tl_top.addStretch(1)
        self.tl_stats_lbl = QLabel("0 events plotted")
        self.tl_stats_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['text_secondary']}; font-family: Consolas, monospace;"
        )
        tl_top.addWidget(self.tl_stats_lbl)
        tl_vbox.addLayout(tl_top)

        self.timeline_widget = AttackTimelineWidget()
        self.timeline_widget.event_selected.connect(self.inspect_alert_dict)
        tl_vbox.addWidget(self.timeline_widget)
        root.addWidget(tl_panel)

        # ------------------------------------------------------------------
        # 3. Master-Detail Investigation Split
        # ------------------------------------------------------------------
        main_split = QSplitter(Qt.Orientation.Horizontal)

        # Left Master: Alerts Table + Bottom Correlated Incidents / DPI / Suppressed Rules Tabs
        left_split = QSplitter(Qt.Orientation.Vertical)

        alerts_panel = QFrame()
        alerts_panel.setProperty("class", "surface_panel")
        al_vbox = QVBoxLayout(alerts_panel)
        al_vbox.setContentsMargins(12, 8, 12, 8)
        al_vbox.setSpacing(6)

        self.alert_table = QTableWidget(0, 10)
        self.alert_table.setHorizontalHeaderLabels(
            ["Timestamp", "Origin", "Status", "Severity", "Alert Type", "Classification", "Proto", "Source IP", "Target IP", "Hits"]
        )
        self.alert_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.alert_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.alert_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.alert_table.verticalHeader().setVisible(False)
        self.alert_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.alert_table.setColumnWidth(0, 128)
        self.alert_table.setColumnWidth(1, 52)
        self.alert_table.setColumnWidth(2, 92)
        self.alert_table.setColumnWidth(3, 70)
        self.alert_table.setColumnWidth(5, 118)
        self.alert_table.setColumnWidth(6, 52)
        self.alert_table.setColumnWidth(7, 106)
        self.alert_table.setColumnWidth(8, 106)
        self.alert_table.setColumnWidth(9, 46)
        self.alert_table.itemSelectionChanged.connect(self._on_table_select)
        al_vbox.addWidget(self.alert_table, stretch=1)

        # Pagination row
        pager_hbox = QHBoxLayout()
        self.prev_btn = QPushButton("Prev Page")
        self.prev_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.prev_btn.clicked.connect(self._prev_page)
        pager_hbox.addWidget(self.prev_btn)

        self.page_lbl = QLabel("Page 1 of 1 (Total: 0)")
        self.page_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['text_secondary']}; font-family: Consolas, monospace;"
        )
        pager_hbox.addWidget(self.page_lbl)

        self.next_btn = QPushButton("Next Page")
        self.next_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.next_btn.clicked.connect(self._next_page)
        pager_hbox.addWidget(self.next_btn)

        pager_hbox.addStretch(1)
        pager_hbox.addWidget(QLabel("Rows / Page:"))
        self.page_size_combo = QComboBox()
        self.page_size_combo.addItems(["50", "100", "250"])
        self.page_size_combo.currentTextChanged.connect(lambda _: self._reset_and_refresh())
        pager_hbox.addWidget(self.page_size_combo)
        al_vbox.addLayout(pager_hbox)

        # Bottom Tabs: (1) Correlated Incidents | (2) Protocol & GeoIP Stream | (3) Suppressed FP Rules
        self.sub_tabs = QTabWidget()

        corr_tab = QWidget()
        corr_vbox = QVBoxLayout(corr_tab)
        corr_vbox.setContentsMargins(6, 6, 6, 6)
        self.corr_table = QTableWidget(0, 7)
        self.corr_table.setHorizontalHeaderLabels(
            ["Incident ID", "Origin", "Max Sev", "Actor IP", "Target IP", "Hits", "Correlation Basis"]
        )
        self.corr_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.corr_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.corr_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.corr_table.verticalHeader().setVisible(False)
        self.corr_table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.corr_table.setColumnWidth(0, 82)
        self.corr_table.setColumnWidth(1, 68)
        self.corr_table.setColumnWidth(2, 74)
        self.corr_table.setColumnWidth(3, 110)
        self.corr_table.setColumnWidth(4, 110)
        self.corr_table.setColumnWidth(5, 55)
        self.corr_table.itemSelectionChanged.connect(self._on_incident_selected)
        corr_vbox.addWidget(self.corr_table)
        self.sub_tabs.addTab(corr_tab, "Correlated Incidents (5-Min Window)")

        dpi_tab = QWidget()
        dpi_vbox = QVBoxLayout(dpi_tab)
        dpi_vbox.setContentsMargins(6, 6, 6, 6)
        self.dpi_table = QTableWidget(0, 6)
        self.dpi_table.setHorizontalHeaderLabels(
            ["Timestamp", "Proto", "Source / Device", "Destination / Domain", "Service / GeoIP", "Details"]
        )
        self.dpi_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.dpi_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.dpi_table.verticalHeader().setVisible(False)
        self.dpi_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.dpi_table.setColumnWidth(0, 130)
        self.dpi_table.setColumnWidth(1, 56)
        self.dpi_table.setColumnWidth(2, 130)
        self.dpi_table.setColumnWidth(3, 155)
        self.dpi_table.setColumnWidth(4, 145)
        dpi_vbox.addWidget(self.dpi_table)
        self.sub_tabs.addTab(dpi_tab, "Deep Packet Protocol && GeoIP Stream")

        supp_tab = QWidget()
        supp_vbox = QVBoxLayout(supp_tab)
        supp_vbox.setContentsMargins(6, 6, 6, 6)
        supp_top = QHBoxLayout()
        supp_top.addWidget(QLabel("Active False-Positive Suppression Rules (Matching traffic is ignored by alert engine):"))
        supp_top.addStretch(1)
        self.remove_supp_btn = QPushButton("Remove Selected Rule")
        self.remove_supp_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.remove_supp_btn.clicked.connect(self._handle_remove_suppressed_rule)
        supp_top.addWidget(self.remove_supp_btn)
        supp_vbox.addLayout(supp_top)

        self.supp_table = QTableWidget(0, 5)
        self.supp_table.setHorizontalHeaderLabels(["Rule ID", "Created At", "Alert Type", "Source IP", "Reason"])
        self.supp_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.supp_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.supp_table.verticalHeader().setVisible(False)
        self.supp_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.supp_table.setColumnWidth(0, 66)
        self.supp_table.setColumnWidth(1, 135)
        self.supp_table.setColumnWidth(2, 150)
        self.supp_table.setColumnWidth(3, 120)
        supp_vbox.addWidget(self.supp_table)
        self.sub_tabs.addTab(supp_tab, "Suppressed False-Positive Rules")

        left_split.addWidget(alerts_panel)
        left_split.addWidget(self.sub_tabs)
        left_split.setStretchFactor(0, 58)
        left_split.setStretchFactor(1, 42)

        # ------------------------------------------------------------------
        # Right Detail Drawer: 10-Point Playbook + Case Lifecycle & Notes
        # ------------------------------------------------------------------
        right_drawer = QFrame()
        right_drawer.setProperty("class", "surface_panel")
        rd_vbox = QVBoxLayout(right_drawer)
        rd_vbox.setContentsMargins(14, 10, 14, 10)
        rd_vbox.setSpacing(8)

        rd_top = QHBoxLayout()
        rd_hdr = QLabel("Explainable Evidence (10-Point Playbook)")
        rd_hdr.setStyleSheet(f"font-size: 13px; font-weight: 600; color: {PALETTE['text_primary']};")
        rd_top.addWidget(rd_hdr)
        rd_top.addStretch(1)

        self.pivot_ip_btn = QPushButton("Filter by Source IP")
        self.pivot_ip_btn.setEnabled(False)
        self.pivot_ip_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.pivot_ip_btn.clicked.connect(self._pivot_by_current_src_ip)
        rd_top.addWidget(self.pivot_ip_btn)

        self.inspect_host_btn = QPushButton("Inspect Host")
        self.inspect_host_btn.setEnabled(False)
        self.inspect_host_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.inspect_host_btn.clicked.connect(self._inspect_current_host_in_network)
        rd_top.addWidget(self.inspect_host_btn)
        rd_vbox.addLayout(rd_top)

        self.selected_src_ip = ""
        self.explain_box = QPlainTextEdit()
        self.explain_box.setReadOnly(True)
        self.explain_box.setPlainText(
            "Select an alert row from the forensics table or click an event marker on the Attack Timeline "
            "above to inspect its complete 10-point explainability report, confidence rationale, "
            "supporting packet evidence, and recommended response steps."
        )
        rd_vbox.addWidget(self.explain_box, stretch=1)

        # Case Lifecycle, Analyst Notes & False-Positive Suppression Box
        case_hdr = QLabel("Incident Case Status, Analyst Notes & False-Positive Suppression")
        case_hdr.setStyleSheet(f"font-size: 12px; font-weight: 600; color: {PALETTE['text_primary']};")
        rd_vbox.addWidget(case_hdr)

        case_row1 = QHBoxLayout()
        case_row1.addWidget(QLabel("Status:"))
        self.case_status_combo = QComboBox()
        self.case_status_combo.addItems(["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"])
        case_row1.addWidget(self.case_status_combo)

        case_row1.addWidget(QLabel("Analyst Note:"))
        self.case_notes_edit = QLineEdit()
        self.case_notes_edit.setPlaceholderText("Add forensic investigation notes...")
        case_row1.addWidget(self.case_notes_edit, stretch=1)
        rd_vbox.addLayout(case_row1)

        case_row2 = QHBoxLayout()
        self.btn_save_case = QPushButton("Save Status && Notes")
        self.btn_save_case.setProperty("class", "primary_btn")
        self.btn_save_case.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_save_case.clicked.connect(self._handle_save_case_status)
        case_row2.addWidget(self.btn_save_case)

        self.btn_suppress_fp = QPushButton("Suppress Rule (Allowlist)")
        self.btn_suppress_fp.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_suppress_fp.clicked.connect(self._handle_suppress_false_positive)
        case_row2.addWidget(self.btn_suppress_fp)
        rd_vbox.addLayout(case_row2)

        self.case_feedback_lbl = QLabel("")
        self.case_feedback_lbl.setWordWrap(True)
        self.case_feedback_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['accent']}; font-family: Consolas, monospace;"
        )
        rd_vbox.addWidget(self.case_feedback_lbl)

        main_split.addWidget(left_split)
        main_split.addWidget(right_drawer)
        main_split.setStretchFactor(0, 64)
        main_split.setStretchFactor(1, 36)
        root.addWidget(main_split, stretch=1)

        self.refresh_forensics()

    def focus_alert_or_query(self, alert: Optional[Dict[str, Any]] = None, query_str: str = ""):
        if query_str:
            self.search_input.setText(query_str)
            self.current_page = 1
        self.refresh_forensics()
        if alert is not None:
            self.inspect_alert_dict(alert)

    def _clear_filters(self):
        self.sev_combo.setCurrentText("ALL")
        self.status_filter_combo.setCurrentText("ALL")
        self.cls_combo.setCurrentText("ALL")
        self.origin_combo.setCurrentText("ALL")
        self.search_input.clear()
        self._reset_and_refresh()

    def _reset_and_refresh(self):
        self.current_page = 1
        self.refresh_forensics()

    def _prev_page(self):
        if self.current_page > 1:
            self.current_page -= 1
            self.refresh_forensics()

    def _next_page(self):
        if self.current_page < self.total_pages:
            self.current_page += 1
            self.refresh_forensics()

    def _pivot_by_current_src_ip(self):
        if self.selected_src_ip:
            self.search_input.setText(self.selected_src_ip)
            self._reset_and_refresh()

    def _inspect_current_host_in_network(self):
        if self.selected_src_ip and self.on_inspect_host_in_network:
            self.on_inspect_host_in_network(self.selected_src_ip)

    def _handle_clear_alerts(self, confirmed: bool = False):
        if not confirmed:
            ans = QMessageBox.question(
                self,
                "Clear Security Alerts",
                "Clear all stored security alerts from SQLite WAL and logs/security.json?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
        clear_security_alerts()
        get_db().insert_audit_log("ALERTS_CLEARED", "security_alerts", "SUCCESS", "Operator cleared alert history")
        self._reset_and_refresh()

    def _handle_save_case_status(self):
        if not self._current_alert or not self._current_alert.get("id"):
            self.case_feedback_lbl.setText("Select an alert row first.")
            return
        aid = int(self._current_alert["id"])
        new_status = self.case_status_combo.currentText()
        notes = self.case_notes_edit.text().strip()
        db = get_db()
        db.update_alert_status_and_notes(aid, status=new_status, analyst_notes=notes)
        db.insert_audit_log(
            "INCIDENT_UPDATE",
            f"Alert #{aid} ({self._current_alert.get('alert_type')})",
            "SUCCESS",
            f"Updated case status={new_status}, notes='{notes}'",
        )
        self.case_feedback_lbl.setText(f"Saved Alert #{aid} -> Status: {new_status}")
        self.refresh_forensics()

    def _handle_suppress_false_positive(self):
        if not self._current_alert:
            self.case_feedback_lbl.setText("Select an alert row to suppress as False Positive.")
            return
        atype = str(self._current_alert.get("alert_type", "UNKNOWN"))
        src_ip = str(self._current_alert.get("src_ip") or "*")
        reason = self.case_notes_edit.text().strip() or "Marked False Positive by Analyst"
        db = get_db()
        rule_id = db.add_suppressed_rule(alert_type=atype, src_ip=src_ip, dst_ip="*", reason=reason)
        if self._current_alert.get("id"):
            db.update_alert_status_and_notes(int(self._current_alert["id"]), status="FALSE_POSITIVE", analyst_notes=reason)
        db.insert_audit_log(
            "FALSE_POSITIVE_RULE",
            f"{atype} ({src_ip})",
            "SUCCESS",
            f"Created suppression rule #{rule_id}: {reason}",
        )
        self.case_feedback_lbl.setText(f"Suppressed {atype} from {src_ip} (Rule #{rule_id}).")
        self.refresh_forensics()

    def _handle_remove_suppressed_rule(self):
        row = self.supp_table.currentRow()
        if not (0 <= row < len(self._suppressed_rules)):
            return
        rule = self._suppressed_rules[row]
        rid = int(rule["id"])
        db = get_db()
        db.remove_suppressed_rule(rid)
        db.insert_audit_log("FALSE_POSITIVE_RULE", f"Rule #{rid}", "SUCCESS", "Removed suppression rule")
        self.case_feedback_lbl.setText(f"Removed suppression rule #{rid}.")
        self.refresh_forensics()

    def _on_table_select(self):
        row = self.alert_table.currentRow()
        if 0 <= row < len(self._page_items):
            self.inspect_alert_dict(self._page_items[row])

    def _on_incident_selected(self):
        row = self.corr_table.currentRow()
        if 0 <= row < len(self._correlated_incidents):
            inc = self._correlated_incidents[row]
            events = inc.get("events", [])
            if events:
                self.inspect_alert_dict(events[-1])

    def inspect_alert_dict(self, alert: Dict[str, Any]):
        self._current_alert = alert
        exp = explain_alert(alert)
        src_ip = str(alert.get("src_ip") or "")
        self.selected_src_ip = src_ip if src_ip and src_ip != "Unknown" else ""
        self.pivot_ip_btn.setEnabled(bool(self.selected_src_ip))
        self.inspect_host_btn.setEnabled(bool(self.selected_src_ip))

        st = str(alert.get("status", "OPEN")).upper()
        idx = self.case_status_combo.findText(st)
        if idx >= 0:
            self.case_status_combo.setCurrentIndex(idx)
        self.case_notes_edit.setText(str(alert.get("analyst_notes", "")))

        src_geo = self.geo_service.get_location(src_ip) if src_ip else None
        dst_ip = str(alert.get("dst_ip") or "")
        dst_geo = self.geo_service.get_location(dst_ip) if dst_ip else None
        src_geo_str = f"{src_geo.get('country', 'LAN')} / {src_geo.get('service', 'Host')}" if src_geo else "N/A"
        dst_geo_str = f"{dst_geo.get('country', 'LAN')} / {dst_geo.get('service', 'Host')}" if dst_geo else "N/A"

        notes_line = f"\n   Analyst Notes: {alert['analyst_notes']}" if alert.get("analyst_notes") else ""

        text = (
            f"CASE STATUS: {st} (Alert ID: #{alert.get('id', '-')})\n"
            f"1. WHAT HAPPENED\n"
            f"   {exp['what_happened']}\n\n"
            f"2. WHEN IT HAPPENED\n"
            f"   {exp['when_happened']}\n\n"
            f"3. SOURCE --> TARGET & GEO/SERVICE ATTRIBUTION\n"
            f"   Flow  : {exp['src_dst']}\n"
            f"   Source: {src_geo_str}   |   Target: {dst_geo_str}\n\n"
            f"4. DETECTOR / ENGINE RULE\n"
            f"   {exp['detector_name']}\n\n"
            f"5. SUPPORTING PACKET EVIDENCE\n"
            f"   {exp['supporting_evidence']}{notes_line}\n\n"
            f"6. WHY THIS ACTIVITY IS SUSPICIOUS\n"
            f"   {exp['why_suspicious']}\n\n"
            f"7. SEVERITY & CLASSIFICATION\n"
            f"   {exp['severity_and_class']}\n\n"
            f"8. CONFIDENCE RATIONALE & LIMITATIONS\n"
            f"   {exp['confidence_explanation']}\n\n"
            f"9. EVENT ORIGIN MODE\n"
            f"   {exp['origin_mode']}\n\n"
            f"10. RECOMMENDED RESPONSE PLAYBOOK\n"
            f"{exp['recommended_response']}"
        )
        self.explain_box.setPlainText(text)

    def refresh_forensics(self):
        db = get_db()
        page_size = int(self.page_size_combo.currentText() or 50)
        res = db.query_alerts_paginated(
            page=self.current_page,
            page_size=page_size,
            severity=self.sev_combo.currentText(),
            classification=self.cls_combo.currentText(),
            search=self.search_input.text().strip(),
            origin=self.origin_combo.currentText(),
            status=self.status_filter_combo.currentText(),
            newest_first=True,
        )

        self._page_items = res["items"]
        self.current_page = res["page"]
        self.total_pages = res["total_pages"]
        total = res["total"]

        self.page_lbl.setText(f"Page {self.current_page} of {self.total_pages} (Total: {total:,})")
        self.prev_btn.setEnabled(self.current_page > 1)
        self.next_btn.setEnabled(self.current_page < self.total_pages)

        # Populate Alert Table
        self.alert_table.setRowCount(len(self._page_items))
        for r_idx, a in enumerate(self._page_items):
            is_sim = bool(a.get("is_simulated", False))
            sev = str(a.get("severity", "LOW")).upper()
            st = str(a.get("status", "OPEN")).upper()
            col_hex = severity_color(sev, is_simulated=is_sim)

            vals = [
                str(a.get("timestamp", ""))[:19].replace("T", " "),
                "SIM" if is_sim else "REAL",
                st,
                sev,
                str(a.get("alert_type", "UNKNOWN")),
                str(a.get("classification", "")),
                str(a.get("protocol", "IP")),
                str(a.get("src_ip", "")),
                str(a.get("dst_ip", "")),
                str(a.get("hit_count", 1)),
            ]
            for c_idx, val in enumerate(vals):
                item = QTableWidgetItem(val)
                if c_idx in (1, 2, 3, 6, 9):
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if c_idx in (1, 3):
                    item.setForeground(QColor(col_hex))
                elif c_idx == 2:
                    if st in ("RESOLVED", "FALSE_POSITIVE"):
                        item.setForeground(QColor(PALETTE["text_muted"]))
                    elif st == "INVESTIGATING":
                        item.setForeground(QColor(PALETTE["medium"]))
                    else:
                        item.setForeground(QColor(PALETTE["accent"]))
                self.alert_table.setItem(r_idx, c_idx, item)

        # Update Attack Timeline
        chronological = list(reversed(self._page_items))
        self.timeline_widget.set_events(chronological)
        real_cnt = sum(1 for x in chronological if not x.get("is_simulated"))
        sim_cnt = len(chronological) - real_cnt
        self.tl_stats_lbl.setText(f"{len(chronological)} events plotted ({real_cnt} Real, {sim_cnt} Simulated)")

        # Update Correlated Incidents Table
        self._correlated_incidents = correlate_incidents(self._page_items, window_sec=300.0)
        self.corr_table.setRowCount(len(self._correlated_incidents))
        for r_idx, inc in enumerate(self._correlated_incidents):
            is_sim = inc.get("origin") == "SIMULATED"
            sev = str(inc.get("max_severity", "LOW")).upper()
            col_hex = severity_color(sev, is_simulated=is_sim)
            vals = [
                str(inc.get("incident_id", "")),
                str(inc.get("origin", "REAL")),
                sev,
                str(inc.get("src_ip", "-")),
                str(inc.get("dst_ip", "-")),
                str(inc.get("total_hits", 1)),
                str(inc.get("correlation_rule", "")),
            ]
            for c_idx, val in enumerate(vals):
                item = QTableWidgetItem(val)
                if c_idx in (0, 1, 2, 5):
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if c_idx in (1, 2):
                    item.setForeground(QColor(col_hex))
                self.corr_table.setItem(r_idx, c_idx, item)

        # Populate Deep Packet Protocol & GeoIP Stream + Suppressed Rules
        self._refresh_dpi_table()
        self._refresh_suppressed_rules_table()

        if self._page_items and self.alert_table.currentRow() < 0:
            self.alert_table.selectRow(0)

    def _refresh_suppressed_rules_table(self):
        self._suppressed_rules = get_db().query_suppressed_rules()
        self.supp_table.setRowCount(len(self._suppressed_rules))
        for r_idx, r in enumerate(self._suppressed_rules):
            vals = [
                str(r.get("id", "")),
                str(r.get("created_at", ""))[:19].replace("T", " "),
                str(r.get("alert_type", "")),
                str(r.get("src_ip", "*")),
                str(r.get("reason", "")),
            ]
            for c_idx, val in enumerate(vals):
                it = QTableWidgetItem(val)
                if c_idx in (0, 2, 3):
                    it.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.supp_table.setItem(r_idx, c_idx, it)

    def _refresh_dpi_table(self):
        db = get_db()
        dns_rows = db.query_dns(limit=40)
        proto_rows = db.query_protocol_events(limit=40)

        combined: List[Tuple[str, str, str, str, str, str]] = []
        for d in dns_rows[-30:]:
            ts = str(d.get("timestamp", ""))[:19].replace("T", " ")
            src = f"{d.get('device', 'Host')} ({d.get('ip', '')})"
            dom = str(d.get("domain", ""))
            srv_ip = str(d.get("dns_server", ""))
            geo = self.geo_service.get_location(srv_ip) if srv_ip else None
            svc = geo.get("service", "DNS Resolver") if geo else "DNS Query"
            combined.append((ts, "DNS", src, dom, svc, f"Query Type: {d.get('query_type', 'A')} via {srv_ip}"))

        for p in proto_rows[-30:]:
            ts = str(p.get("timestamp", ""))[:19].replace("T", " ")
            ptype = str(p.get("type", "HTTP")).upper()
            src = str(p.get("source_ip", ""))
            dst = str(p.get("destination_ip", ""))
            geo = self.geo_service.get_location(dst) if dst else None
            svc = f"{geo.get('country', 'LAN')} ({geo.get('service', 'Host')})" if geo else "LAN / External"
            if p.get("http"):
                h = p["http"]
                det = f"{h.get('method') or 'RESP'} {h.get('host') or ''}{h.get('url') or ''} (UA: {h.get('user_agent') or '-'})"
            elif p.get("ftp"):
                f_info = p["ftp"]
                det = f"FTP {f_info.get('command', '')} {f_info.get('argument', '')}"
            else:
                det = f"Port {p.get('port', 0)}"
            combined.append((ts, ptype, src, dst, svc, det))

        combined.sort(key=lambda x: x[0], reverse=True)
        combined = combined[:50]

        self.dpi_table.setRowCount(len(combined))
        for r_idx, row_tuple in enumerate(combined):
            for c_idx, val in enumerate(row_tuple):
                it = QTableWidgetItem(val)
                if c_idx == 1:
                    it.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    it.setForeground(QColor(PALETTE["accent"]))
                self.dpi_table.setItem(r_idx, c_idx, it)

    def update_telemetry(self, payload: Dict[str, Any]):
        db_ver = int(payload.get("db_summary", {}).get("version", 0))
        if db_ver != self._last_db_ver:
            self._last_db_ver = db_ver
            self.refresh_forensics()
