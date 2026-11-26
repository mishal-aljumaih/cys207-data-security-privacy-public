"""
Home-NIDS v3.1 - Workspace A: MONITOR (Phase 1 Dashboard Redesign)
==================================================================
Redesigned for clarity, hierarchy, and zero crowding while preserving
100% of existing functionality and the restrained charcoal design system:
- Consolidated 4-Pillar Operational Header:
  1. SECURITY STATUS (0-100 Score, Posture Grade, Telemetry Completeness)
  2. ACTIVE THREATS (Real Threat Count, Critical/High Breakdown, Simulated Count)
  3. LIVE TRAFFIC (Live pkt/s Rate, Total Packets & MB Volume)
  4. NETWORK & GATEWAY (Online / Total LAN Endpoints, Gateway Model & Reachability)
- Asymmetric 2-Column Master-Detail Layout:
  - Left Primary Column (68%):
    - Top: Anti-aliased Real-Time Packet Throughput chart (30s window) +
      Protocol & Cloud Distribution panel.
    - Bottom: Spacious tabbed workbench switching cleanly between
      (1) Live Threat & Incident Stream Table (with one-click Investigate jump) and
      (2) Batched Packet & DPI Telemetry Console (with latest-event preview bar).
  - Right Security Posture Inspector (32%):
    - Clear 0-100 Posture Score header, progress bar, delta explanation,
      untruncated 5-Factor Risk Deduction table, historical score trend,
      and Top Cloud Service destinations.
"""

from typing import Any, Callable, Dict, List, Optional, Tuple

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..bridge import BackendBridge
from ..theme import PALETTE, severity_color
from ..widgets.charts import ProtocolDistributionWidget, ThroughputChartWidget


class MonitorWorkspace(QWidget):
    """Workspace A: Redesigned v3.1 Network Monitor prioritizing Security Status, Live Threats, and Traffic."""

    def __init__(
        self,
        bridge: BackendBridge,
        on_open_investigate: Optional[Callable[[Optional[Dict[str, Any]]], None]] = None,
        parent: Optional[QWidget] = None,
    ):
        super().__init__(parent)
        self.bridge = bridge
        self.on_open_investigate = on_open_investigate
        self._recent_alerts: List[Dict[str, Any]] = []
        # track DB change_version so we only redraw tables when new alerts actually arrive
        self._last_rendered_db_ver = -1

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 14, 18, 14)
        root.setSpacing(14)

        # ------------------------------------------------------------------
        # 1. Consolidated 4-Pillar Operational Header (Uncluttered Hierarchy)
        # ------------------------------------------------------------------
        strip = QFrame()
        strip.setProperty("class", "surface_panel")
        strip_hbox = QHBoxLayout(strip)
        strip_hbox.setContentsMargins(18, 12, 18, 12)
        strip_hbox.setSpacing(24)

        self.metric_labels: Dict[str, Tuple[QLabel, QLabel]] = {}
        metrics_spec = [
            ("score", "SECURITY STATUS", "100 / 100  STRONG", "Initializing telemetry..."),
            ("threats", "ACTIVE REAL THREATS", "0", "0 Critical · 0 High  (0 Simulated)"),
            ("packets", "LIVE TRAFFIC", "0 pkt/s", "0 packets · 0.00 MB total"),
            ("endpoints", "NETWORK & GATEWAY", "0 / 0 Online", "Probing default gateway..."),
        ]

        for idx, (key, title, val, sub) in enumerate(metrics_spec):
            col = QVBoxLayout()
            col.setSpacing(3)
            t_lbl = QLabel(title)
            t_lbl.setStyleSheet(
                f"font-size: 11px; font-weight: 600; letter-spacing: 0.4px; color: {PALETTE['text_muted']};"
            )
            v_lbl = QLabel(val)
            v_lbl.setStyleSheet(
                f"font-size: 17px; font-weight: 700; color: {PALETTE['text_primary']}; font-family: Consolas, monospace;"
            )
            s_lbl = QLabel(sub)
            s_lbl.setStyleSheet(
                f"font-size: 11px; color: {PALETTE['text_secondary']}; font-family: Consolas, monospace;"
            )
            col.addWidget(t_lbl)
            col.addWidget(v_lbl)
            col.addWidget(s_lbl)
            strip_hbox.addLayout(col, stretch=1)
            self.metric_labels[key] = (v_lbl, s_lbl)

            if idx < len(metrics_spec) - 1:
                div = QFrame()
                div.setFrameShape(QFrame.Shape.VLine)
                div.setStyleSheet(f"color: {PALETTE['border']};")
                strip_hbox.addWidget(div)

        root.addWidget(strip)

        # ------------------------------------------------------------------
        # 2. Main 2-Column Asymmetric Master-Detail Layout
        # ------------------------------------------------------------------
        workspace_split = QSplitter(Qt.Orientation.Horizontal)

        # ==================================================================
        # LEFT PRIMARY COLUMN (68%): Live Traffic Charts + Spacious Threat Stream
        # ==================================================================
        left_col_split = QSplitter(Qt.Orientation.Vertical)

        # Top Left: Dual Anti-Aliased Traffic & Protocol Charts
        charts_split = QSplitter(Qt.Orientation.Horizontal)

        left_chart_frame = QFrame()
        left_chart_frame.setProperty("class", "surface_panel")
        lc_vbox = QVBoxLayout(left_chart_frame)
        lc_vbox.setContentsMargins(14, 10, 14, 10)
        lc_vbox.setSpacing(6)
        lc_hdr = QLabel("Real-Time Packet Throughput (30-Second Window)")
        lc_hdr.setStyleSheet(f"font-size: 13px; font-weight: 600; color: {PALETTE['text_primary']};")
        self.throughput_chart = ThroughputChartWidget()
        lc_vbox.addWidget(lc_hdr)
        lc_vbox.addWidget(self.throughput_chart, stretch=1)

        right_chart_frame = QFrame()
        right_chart_frame.setProperty("class", "surface_panel")
        rc_vbox = QVBoxLayout(right_chart_frame)
        rc_vbox.setContentsMargins(14, 10, 14, 10)
        rc_vbox.setSpacing(6)
        rc_hdr = QLabel("Protocol & Alert Distribution")
        rc_hdr.setStyleSheet(f"font-size: 13px; font-weight: 600; color: {PALETTE['text_primary']};")
        self.proto_chart = ProtocolDistributionWidget()
        rc_vbox.addWidget(rc_hdr)
        rc_vbox.addWidget(self.proto_chart, stretch=1)

        charts_split.addWidget(left_chart_frame)
        charts_split.addWidget(right_chart_frame)
        charts_split.setStretchFactor(0, 62)
        charts_split.setStretchFactor(1, 38)

        # Bottom Left: Uncluttered Tabbed Live Threat Stream & Telemetry Console
        activity_panel = QFrame()
        activity_panel.setProperty("class", "surface_panel")
        act_vbox = QVBoxLayout(activity_panel)
        act_vbox.setContentsMargins(14, 10, 14, 10)
        act_vbox.setSpacing(8)

        act_header = QHBoxLayout()
        act_title = QLabel("Live Threats & Telemetry Workbench")
        act_title.setStyleSheet(f"font-size: 13px; font-weight: 600; color: {PALETTE['text_primary']};")
        act_header.addWidget(act_title)
        act_header.addStretch(1)

        self.sev_summary_lbl = QLabel("Crit: 0  ·  High: 0  ·  Med: 0  ·  Low: 0  ·  Sim: 0")
        self.sev_summary_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['text_secondary']}; font-family: Consolas, monospace;"
        )
        act_header.addWidget(self.sev_summary_lbl)
        act_header.addSpacing(8)

        open_inv_btn = QPushButton("Investigate Selected")
        open_inv_btn.setProperty("class", "primary_btn")
        open_inv_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        open_inv_btn.clicked.connect(self._handle_investigate_selected)
        act_header.addWidget(open_inv_btn)
        act_vbox.addLayout(act_header)

        self.workbench_tabs = QTabWidget()

        # Tab 1: Live Threat & Incident Stream Table
        inc_tab = QWidget()
        inc_tab_vbox = QVBoxLayout(inc_tab)
        inc_tab_vbox.setContentsMargins(6, 6, 6, 6)

        self.incident_table = QTableWidget(0, 7)
        self.incident_table.setHorizontalHeaderLabels(
            ["Time", "Origin", "Severity", "Detection Type", "Source IP", "Target IP", "Hits"]
        )
        self.incident_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.incident_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.incident_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.incident_table.verticalHeader().setVisible(False)
        self.incident_table.verticalHeader().setDefaultSectionSize(28)
        self.incident_table.horizontalHeader().setStretchLastSection(False)
        self.incident_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.incident_table.setColumnWidth(0, 82)
        self.incident_table.setColumnWidth(1, 66)
        self.incident_table.setColumnWidth(2, 84)
        self.incident_table.setColumnWidth(4, 128)
        self.incident_table.setColumnWidth(5, 128)
        self.incident_table.setColumnWidth(6, 56)
        self.incident_table.cellDoubleClicked.connect(lambda _r, _c: self._handle_investigate_selected())
        inc_tab_vbox.addWidget(self.incident_table)
        self.workbench_tabs.addTab(inc_tab, "Live Threat Stream")

        # Tab 2: Batched Packet & DPI Telemetry Console
        con_tab = QWidget()
        con_tab_vbox = QVBoxLayout(con_tab)
        con_tab_vbox.setContentsMargins(6, 6, 6, 6)
        con_tab_vbox.setSpacing(6)

        con_top = QHBoxLayout()
        con_hint = QLabel("Batched 500ms Scapy Packet, DNS, HTTP & Anomaly Stream")
        con_hint.setStyleSheet(f"font-size: 11px; color: {PALETTE['text_secondary']};")
        con_top.addWidget(con_hint)
        con_top.addStretch(1)
        clr_btn = QPushButton("Clear Console")
        clr_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        con_top.addWidget(clr_btn)
        con_tab_vbox.addLayout(con_top)

        self.log_console = QPlainTextEdit()
        self.log_console.setReadOnly(True)
        self.log_console.setMaximumBlockCount(250)
        self.log_console.appendPlainText(
            "[SYSTEM] Home-NIDS v3.1 Monitor Workspace Ready. SQLite WAL Storage Online."
        )
        clr_btn.clicked.connect(self.log_console.clear)
        con_tab_vbox.addWidget(self.log_console, stretch=1)
        self.workbench_tabs.addTab(con_tab, "Packet && DPI Console")

        act_vbox.addWidget(self.workbench_tabs, stretch=1)

        # Subtle single-line latest telemetry ticker at bottom of workbench
        self.latest_log_ticker = QLabel("[SYSTEM] Standby — Click 'Start Capture' or 'Simulate' to stream live traffic.")
        self.latest_log_ticker.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['text_secondary']}; font-family: Consolas, monospace; padding: 2px 4px;"
        )
        act_vbox.addWidget(self.latest_log_ticker)

        left_col_split.addWidget(charts_split)
        left_col_split.addWidget(activity_panel)
        left_col_split.setStretchFactor(0, 42)
        left_col_split.setStretchFactor(1, 58)

        # ==================================================================
        # RIGHT INSPECTOR COLUMN (32%): Security Posture & Risk Factors
        # ==================================================================
        right_inspector = QFrame()
        right_inspector.setProperty("class", "surface_panel")
        ri_vbox = QVBoxLayout(right_inspector)
        ri_vbox.setContentsMargins(16, 12, 16, 12)
        ri_vbox.setSpacing(10)

        ri_hdr = QLabel("Security Posture & Factor Breakdown")
        ri_hdr.setStyleSheet(f"font-size: 13px; font-weight: 600; color: {PALETTE['text_primary']};")
        ri_vbox.addWidget(ri_hdr)

        score_row = QHBoxLayout()
        self.score_big_lbl = QLabel("100 / 100")
        self.score_big_lbl.setStyleSheet(
            f"font-size: 22px; font-weight: 700; color: {PALETTE['accent']}; font-family: Consolas, monospace;"
        )
        self.score_grade_lbl = QLabel("STRONG")
        self.score_grade_lbl.setStyleSheet(
            f"background-color: {PALETTE['accent_subtle']}; color: {PALETTE['accent']}; "
            f"border: 1px solid #1E4638; border-radius: 4px; padding: 3px 10px; font-size: 11px; font-weight: 600;"
        )
        score_row.addWidget(self.score_big_lbl)
        score_row.addWidget(self.score_grade_lbl)
        score_row.addStretch(1)
        ri_vbox.addLayout(score_row)

        self.score_bar = QProgressBar()
        self.score_bar.setRange(0, 100)
        self.score_bar.setValue(100)
        self.score_bar.setTextVisible(False)
        self.score_bar.setFixedHeight(6)
        self.score_bar.setStyleSheet(
            f"QProgressBar {{ background-color: {PALETTE['bg_main']}; border: 1px solid {PALETTE['border']}; border-radius: 3px; }}"
            f"QProgressBar::chunk {{ background-color: {PALETTE['accent']}; border-radius: 2px; }}"
        )
        ri_vbox.addWidget(self.score_bar)

        self.completeness_lbl = QLabel("Completeness: Initializing telemetry...")
        self.completeness_lbl.setWordWrap(True)
        self.completeness_lbl.setStyleSheet(f"font-size: 11px; color: {PALETTE['text_secondary']};")
        ri_vbox.addWidget(self.completeness_lbl)

        self.delta_lbl = QLabel("Baseline assessment: 0 active risk deductions.")
        self.delta_lbl.setWordWrap(True)
        self.delta_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['text_primary']}; font-family: Consolas, monospace;"
        )
        ri_vbox.addWidget(self.delta_lbl)

        self.factors_table = QTableWidget(5, 2)
        self.factors_table.setHorizontalHeaderLabels(["Security Risk Factor & Evidence", "Impact"])
        self.factors_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.factors_table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.factors_table.setWordWrap(True)
        self.factors_table.verticalHeader().setVisible(False)
        self.factors_table.verticalHeader().setDefaultSectionSize(44)
        self.factors_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.factors_table.setColumnWidth(1, 68)
        ri_vbox.addWidget(self.factors_table, stretch=1)

        self.trend_lbl = QLabel("Posture Trend: [100]")
        self.trend_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['text_secondary']}; font-family: Consolas, monospace;"
        )
        ri_vbox.addWidget(self.trend_lbl)

        self.cloud_lbl = QLabel("Cloud Traffic: Waiting for external traffic attribution...")
        self.cloud_lbl.setWordWrap(True)
        self.cloud_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['text_secondary']}; font-family: Consolas, monospace;"
        )
        ri_vbox.addWidget(self.cloud_lbl)

        workspace_split.addWidget(left_col_split)
        workspace_split.addWidget(right_inspector)
        workspace_split.setStretchFactor(0, 67)
        workspace_split.setStretchFactor(1, 33)
        root.addWidget(workspace_split, stretch=1)

    def _handle_investigate_selected(self):
        if not self.on_open_investigate:
            return
        row = self.incident_table.currentRow()
        if 0 <= row < len(self._recent_alerts):
            self.on_open_investigate(self._recent_alerts[row])
        else:
            self.on_open_investigate(None)

    def update_telemetry(self, payload: Dict[str, Any]):
        pkts = payload.get("packets_captured", 0)
        rate = payload.get("pkt_rate", 0)
        mb = payload.get("total_mb", 0.0)
        reg_devs = payload.get("registered_devices_count", 0)
        on_disc = payload.get("online_discovered_count", 0)
        tot_disc = payload.get("total_discovered_count", 0)
        dns_cnt = payload.get("dns_count", 0)
        http_cnt = payload.get("http_count", 0)

        db_sum = payload.get("db_summary", {})
        sev = db_sum.get("sev_counts", {})
        real_cnt = db_sum.get("real_alert_count", 0)
        sim_cnt = sev.get("SIMULATED", 0)

        score_info = payload.get("security_score") or {}
        sc_val = int(score_info.get("score", 100))
        grade = score_info.get("grade", "STRONG")
        comp_short = str(score_info.get("completeness", "INITIALIZING")).split("(")[0].strip()

        router = payload.get("router_info") or {}
        gw_ip = router.get("gateway_ip")
        gw_prod = router.get("manufacturer", "Gateway")
        gw_text = f"Gateway: {gw_prod} ({gw_ip})" if gw_ip else f"{reg_devs} registered assets"

        if sc_val >= 85:
            sc_col = PALETTE["accent"]
        elif sc_val >= 70:
            sc_col = PALETTE["medium"]
        elif sc_val >= 50:
            sc_col = PALETTE["high"]
        else:
            sc_col = PALETTE["critical"]

        # Update 4 Consolidated Header Pillars
        self.metric_labels["score"][0].setText(f"{sc_val} / 100  {grade}")
        self.metric_labels["score"][0].setStyleSheet(
            f"font-size: 17px; font-weight: 700; color: {sc_col}; font-family: Consolas, monospace;"
        )
        self.metric_labels["score"][1].setText(comp_short)

        self.metric_labels["threats"][0].setText(f"{real_cnt:,} Real")
        self.metric_labels["threats"][0].setStyleSheet(
            f"font-size: 17px; font-weight: 700; color: {PALETTE['critical'] if sev.get('CRITICAL', 0) > 0 else (PALETTE['high'] if sev.get('HIGH', 0) > 0 else PALETTE['text_primary'])}; font-family: Consolas, monospace;"
        )
        self.metric_labels["threats"][1].setText(
            f"{sev.get('CRITICAL', 0)} Crit · {sev.get('HIGH', 0)} High  ({sim_cnt} Sim)"
        )

        self.metric_labels["packets"][0].setText(f"{rate} pkt/s")
        self.metric_labels["packets"][1].setText(f"{pkts:,} pkts · {mb:.2f} MB")

        self.metric_labels["endpoints"][0].setText(f"{on_disc} / {tot_disc} Online")
        self.metric_labels["endpoints"][1].setText(gw_text)

        svcs = payload.get("service_counts") or {}
        if svcs:
            top_svcs = sorted(svcs.items(), key=lambda x: x[1], reverse=True)[:4]
            svc_str = " · ".join(f"{k}: {v}" for k, v in top_svcs)
            self.cloud_lbl.setText(f"Cloud Services ({dns_cnt:,} DNS / {http_cnt} HTTP): {svc_str}")
        else:
            self.cloud_lbl.setText(f"DPI Telemetry: {dns_cnt:,} DNS queries · {http_cnt} HTTP requests")

        # Update Anti-Aliased Charts
        self.throughput_chart.set_values(payload.get("throughput_history", []))
        self.proto_chart.set_counts(payload.get("protocol_counts", {}))

        self.sev_summary_lbl.setText(
            f"Crit: {sev.get('CRITICAL', 0)}  ·  High: {sev.get('HIGH', 0)}  ·  "
            f"Med: {sev.get('MEDIUM', 0)}  ·  Low: {sev.get('LOW', 0)}  ·  Sim: {sim_cnt}"
        )

        # Update Security Posture Inspector
        self.score_big_lbl.setText(f"{sc_val} / 100")
        self.score_big_lbl.setStyleSheet(
            f"font-size: 22px; font-weight: 700; color: {sc_col}; font-family: Consolas, monospace;"
        )
        self.score_grade_lbl.setText(grade)
        self.score_bar.setValue(sc_val)
        self.score_bar.setStyleSheet(
            f"QProgressBar {{ background-color: {PALETTE['bg_main']}; border: 1px solid {PALETTE['border']}; border-radius: 3px; }}"
            f"QProgressBar::chunk {{ background-color: {sc_col}; border-radius: 2px; }}"
        )
        self.completeness_lbl.setText(f"Completeness: {score_info.get('completeness', '-')}")
        self.delta_lbl.setText(score_info.get("delta_explanation", "-"))

        factors = score_info.get("factors", [])
        self.factors_table.setRowCount(len(factors))
        for r_idx, f in enumerate(factors):
            ded = int(f.get("deduction", 0))
            name_str = str(f.get("name", ""))
            det_str = str(f.get("detail", ""))
            it_name = QTableWidgetItem(f"{name_str}\n{det_str}")
            it_name.setToolTip(f"{name_str}: {det_str}")
            it_ded = QTableWidgetItem(f"{ded} pts")
            it_ded.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if ded < 0:
                it_ded.setForeground(QColor(PALETTE["critical"] if ded <= -10 else PALETTE["medium"]))
            else:
                it_ded.setForeground(QColor(PALETTE["accent"]))
            self.factors_table.setItem(r_idx, 0, it_name)
            self.factors_table.setItem(r_idx, 1, it_ded)

        hist = score_info.get("history", [])
        if hist:
            pts = " -> ".join(str(h.get("score", sc_val)) for h in hist[-7:])
            self.trend_lbl.setText(f"Posture Trend: [{pts}]")

        # Update Incident Stream Table only when DB version changes
        db_ver = int(db_sum.get("version", 0))
        if db_ver != self._last_rendered_db_ver:
            self._last_rendered_db_ver = db_ver
            recent = list(reversed(db_sum.get("recent_alerts", [])[-20:]))
            self._recent_alerts = recent
            self.incident_table.setRowCount(len(recent))
            for r_idx, a in enumerate(recent):
                is_sim = bool(a.get("is_simulated", False))
                s_str = str(a.get("severity", "LOW")).upper()
                col_hex = severity_color(s_str, is_simulated=is_sim)

                vals = [
                    str(a.get("timestamp", ""))[11:19],
                    "SIM" if is_sim else "REAL",
                    s_str,
                    str(a.get("alert_type", "UNKNOWN")),
                    str(a.get("src_ip", "")),
                    str(a.get("dst_ip", "")),
                    str(a.get("hit_count", 1)),
                ]
                for c_idx, text in enumerate(vals):
                    item = QTableWidgetItem(text)
                    if c_idx in (0, 1, 2, 6):
                        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    if c_idx in (1, 2):
                        item.setForeground(QColor(col_hex))
                    self.incident_table.setItem(r_idx, c_idx, item)

    def append_logs(self, lines: List[str]):
        for line in lines:
            clean = line.rstrip("\n")
            self.log_console.appendPlainText(clean)
            if clean:
                self.latest_log_ticker.setText(clean[:125])
