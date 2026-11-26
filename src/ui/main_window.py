"""
Home-NIDS v2.9 - Enterprise SOC Workstation & Real-Time Command Center
======================================================================
Complete Phase 3.2 UI Redesign:
- Top Global Telemetry & Command Header Bar
- Structured 3-Domain Left Navigation Rail with Active Indicator Strip
- 3-Tier SOC Overview Workstation (6 Accent Metric Cards + Dual Analytical
  Charts + Split Incident Table / Live Packet Telemetry Terminal)
- Full 11-View Navigation (SOC Overview, Network Topology, Attack Timeline,
  Threat & ML Alerts, Protocols & GeoIP, Notification Center, Security Audit Log,
  LAN Discovery, Asset Registry, Router Management, System Settings)
"""

import os
import json
import random
import threading
import webbrowser
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
from datetime import datetime

from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, Raw

from .soc_widgets import (
    COLORS,
    FONTS,
    apply_soc_style,
    configure_tree_severity_tags,
    create_page_header,
    create_metric_card,
)
from .device_ui import DeviceManagerFrame
from .discovery_ui import DeviceDiscoveryFrame
from .router_ui import RouterManagementFrame
from .topology_ui import NetworkTopologyFrame
from .timeline_ui import AttackTimelineFrame
from .notifications_ui import NotificationCenterFrame
from .audit_ui import SecurityAuditLogFrame
from .settings_ui import SettingsFrame
from ..models.devices import load_devices
from ..models.storage import (
    load_bandwidth_data,
    load_dns_data,
    load_alerts,
    load_alerts_paginated,
    clear_security_alerts,
    load_engine_stats,
    load_protocol_events,
    PROJECT_ROOT,
)
from ..models.database import get_db
from ..models.report_exporter import ReportExporter
from ..core.engine import NIDSEngine
from ..core.network_discovery import NetworkDiscoveryManager
from ..core.router_manager import RouterManager
from ..core.security_score import SecurityScoreEngine
from ..core.alert_explainer import explain_alert, correlate_incidents


class DashboardFrame(tk.Frame):
    """3-Tier Enterprise SOC Overview Workstation."""

    def __init__(self, master, controller):
        super().__init__(master, bg=COLORS["bg_root"])
        self.controller = controller
        self.throughput_history = [0] * 30
        self.anomaly_history = [0] * 30

        # Tier 1: Compact 6-Metric Telemetry Strip
        kpi_frame = tk.Frame(self, bg=COLORS["bg_root"])
        kpi_frame.pack(fill=tk.X, padx=16, pady=(12, 6))

        self.kpi_vars = {}
        self.kpi_sub_vars = {}
        kpi_specs = [
            ("score", "SECURITY SCORE", "100 / 100", "Evaluating posture...", COLORS["normal"]),
            ("packets", "PACKETS ANALYZED", "0", "0 pkt/s live rate", COLORS["accent_cyan"]),
            ("bandwidth", "NETWORK VOLUME", "0.00 MB", "LAN + WAN traffic", COLORS["accent_teal"]),
            ("devices", "MONITORED ASSETS", "0 / 0", "Active / Registered", COLORS["accent_blue"]),
            ("threats", "REAL INCIDENTS", "0", "0 Crit / 0 High", COLORS["critical"]),
            ("dpi", "DNS / APP DPI", "0 / 0", "DNS / HTTP+FTP", COLORS["medium"]),
        ]

        for idx, (key, title, initial, sub_init, color) in enumerate(kpi_specs):
            v_var = tk.StringVar(value=initial)
            s_var = tk.StringVar(value=sub_init)
            self.kpi_vars[key] = v_var
            self.kpi_sub_vars[key] = s_var
            card = create_metric_card(kpi_frame, title, v_var, s_var, color)
            card.grid(row=0, column=idx, sticky="nsew", padx=3)
            kpi_frame.columnconfigure(idx, weight=1)

        # SOC Severity & Cloud Service Telemetry Ribbon
        ribbon = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=6,
        )
        ribbon.pack(fill=tk.X, padx=19, pady=(2, 6))

        tk.Label(
            ribbon,
            text="INCIDENT MATRIX:",
            bg=COLORS["bg_card"],
            fg=COLORS["text_secondary"],
            font=FONTS["kpi_label"],
        ).pack(side=tk.LEFT, padx=(0, 8))

        self.sev_vars = {}
        for sev_key, sev_bg, sev_fg in [
            ("CRITICAL", "#3B1219", COLORS["critical"]),
            ("HIGH", "#3B1D12", COLORS["high"]),
            ("MEDIUM", "#362C12", COLORS["medium"]),
            ("LOW", "#142642", COLORS["low"]),
            ("SIMULATED", "#0F2F2E", COLORS["accent_teal"]),
        ]:
            sv = tk.StringVar(value=f"{sev_key}: 0")
            self.sev_vars[sev_key] = sv
            tk.Label(
                ribbon,
                textvariable=sv,
                bg=sev_bg,
                fg=sev_fg,
                font=FONTS["mono_bold"],
                padx=8,
                pady=2,
            ).pack(side=tk.LEFT, padx=3)

        self.global_svc_var = tk.StringVar(
            value="CLOUD DESTINATIONS: Monitoring YouTube, Google, Gmail, Drive, Outlook, Cloudflare..."
        )
        tk.Label(
            ribbon,
            textvariable=self.global_svc_var,
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["mono_sm"],
        ).pack(side=tk.RIGHT)

        # Security Score Explainability & Historical Trend Strip (Phase 3.3)
        score_strip = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=5,
        )
        score_strip.pack(fill=tk.X, padx=19, pady=(0, 6))

        self.score_explain_var = tk.StringVar(
            value="POSTURE EXPLANATION: Baseline assessment (100/100) — 0 active risk deductions."
        )
        tk.Label(
            score_strip,
            textvariable=self.score_explain_var,
            bg=COLORS["bg_card"],
            fg=COLORS["text_primary"],
            font=FONTS["mono_sm"],
        ).pack(side=tk.LEFT)

        self.score_trend_var = tk.StringVar(value="TELEMETRY: INITIALIZING | TREND: [100]")
        tk.Label(
            score_strip,
            textvariable=self.score_trend_var,
            bg=COLORS["bg_card"],
            fg=COLORS["accent_teal"],
            font=FONTS["mono_sm"],
        ).pack(side=tk.RIGHT)

        # Tier 2: Dual Analytical Visualizations
        charts_frame = tk.Frame(self, bg=COLORS["bg_root"])
        charts_frame.pack(fill=tk.X, padx=19, pady=4)
        charts_frame.columnconfigure(0, weight=3)
        charts_frame.columnconfigure(1, weight=2)

        left_chart_card = tk.Frame(
            charts_frame,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        left_chart_card.grid(row=0, column=0, sticky="nsew", padx=(0, 5))
        tk.Frame(left_chart_card, bg=COLORS["accent_cyan"], height=2).pack(fill=tk.X, side=tk.TOP)

        l_head = tk.Frame(left_chart_card, bg=COLORS["bg_card"], padx=10, pady=6)
        l_head.pack(fill=tk.X)
        tk.Label(
            l_head,
            text="REAL-TIME PACKET THROUGHPUT (PKT/S — 30S WINDOW)",
            bg=COLORS["bg_card"],
            fg=COLORS["text_secondary"],
            font=FONTS["kpi_label"],
        ).pack(side=tk.LEFT)

        self.line_canvas = tk.Canvas(
            left_chart_card,
            bg=COLORS["bg_root"],
            height=155,
            highlightthickness=0,
        )
        self.line_canvas.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))

        right_chart_card = tk.Frame(
            charts_frame,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        right_chart_card.grid(row=0, column=1, sticky="nsew", padx=(5, 0))
        tk.Frame(right_chart_card, bg=COLORS["accent_teal"], height=2).pack(fill=tk.X, side=tk.TOP)

        r_head = tk.Frame(right_chart_card, bg=COLORS["bg_card"], padx=10, pady=6)
        r_head.pack(fill=tk.X)
        tk.Label(
            r_head,
            text="PROTOCOL & ALERT TELEMETRY DISTRIBUTION",
            bg=COLORS["bg_card"],
            fg=COLORS["text_secondary"],
            font=FONTS["kpi_label"],
        ).pack(side=tk.LEFT)

        self.bar_canvas = tk.Canvas(
            right_chart_card,
            bg=COLORS["bg_root"],
            height=155,
            highlightthickness=0,
        )
        self.bar_canvas.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))

        # Tier 3: Bottom Split Workbench (Live Incident Table + Packet Telemetry Terminal)
        workbench = tk.Frame(self, bg=COLORS["bg_root"])
        workbench.pack(fill=tk.BOTH, expand=True, padx=19, pady=(4, 14))
        workbench.columnconfigure(0, weight=5)
        workbench.columnconfigure(1, weight=4)
        workbench.rowconfigure(0, weight=1)

        # Left: Recent High-Priority Incidents Table
        inc_card = tk.Frame(
            workbench,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        inc_card.grid(row=0, column=0, sticky="nsew", padx=(0, 5))
        tk.Frame(inc_card, bg=COLORS["critical"], height=2).pack(fill=tk.X, side=tk.TOP)

        inc_head = tk.Frame(inc_card, bg=COLORS["bg_card"], padx=10, pady=6)
        inc_head.pack(fill=tk.X)
        tk.Label(
            inc_head,
            text="LIVE INCIDENT & ALERT STREAM (LATEST DETECTIONS)",
            bg=COLORS["bg_card"],
            fg=COLORS["text_secondary"],
            font=FONTS["kpi_label"],
        ).pack(side=tk.LEFT)
        tk.Button(
            inc_head,
            text="Open Forensic View",
            command=lambda: self.controller.show_page("alerts"),
            bg=COLORS["bg_sidebar"],
            fg=COLORS["accent_cyan"],
            font=FONTS["mono_sm"],
            relief=tk.FLAT,
            padx=8,
            pady=1,
            cursor="hand2",
        ).pack(side=tk.RIGHT)

        inc_cols = ("time", "origin", "sev", "type", "src", "dst")
        self.incident_tree = ttk.Treeview(
            inc_card, columns=inc_cols, show="headings", style="Dark.Treeview", height=7
        )
        configure_tree_severity_tags(self.incident_tree)
        self.incident_tree.heading("time", text="TIME")
        self.incident_tree.heading("origin", text="MODE")
        self.incident_tree.heading("sev", text="SEV")
        self.incident_tree.heading("type", text="DETECTION")
        self.incident_tree.heading("src", text="SOURCE IP")
        self.incident_tree.heading("dst", text="TARGET IP")

        self.incident_tree.column("time", width=70, anchor=tk.CENTER)
        self.incident_tree.column("origin", width=55, anchor=tk.CENTER)
        self.incident_tree.column("sev", width=65, anchor=tk.CENTER)
        self.incident_tree.column("type", width=130)
        self.incident_tree.column("src", width=105)
        self.incident_tree.column("dst", width=105)
        self.incident_tree.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)

        # Right: Live Packet & DPI Telemetry Terminal
        log_card = tk.Frame(
            workbench,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        log_card.grid(row=0, column=1, sticky="nsew", padx=(5, 0))
        tk.Frame(log_card, bg=COLORS["accent_blue"], height=2).pack(fill=tk.X, side=tk.TOP)

        log_header = tk.Frame(log_card, bg=COLORS["bg_card"], padx=10, pady=6)
        log_header.pack(fill=tk.X)
        tk.Label(
            log_header,
            text="PACKET & DPI TELEMETRY CONSOLE",
            bg=COLORS["bg_card"],
            fg=COLORS["text_secondary"],
            font=FONTS["kpi_label"],
        ).pack(side=tk.LEFT)
        tk.Button(
            log_header,
            text="Clear Console",
            command=self.clear_logs,
            bg=COLORS["bg_sidebar"],
            fg=COLORS["text_secondary"],
            font=FONTS["mono_sm"],
            relief=tk.FLAT,
            padx=8,
            pady=1,
            cursor="hand2",
        ).pack(side=tk.RIGHT)

        self.log_area = scrolledtext.ScrolledText(
            log_card,
            wrap=tk.WORD,
            font=FONTS["mono"],
            bg=COLORS["bg_root"],
            fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"],
            relief=tk.FLAT,
            height=7,
        )
        self.log_area.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 6))
        self.log_area.tag_config("alert", foreground=COLORS["critical"])
        self.log_area.tag_config("warn", foreground=COLORS["medium"])
        self.log_area.tag_config("info", foreground=COLORS["accent_cyan"])
        self.log_area.tag_config("ok", foreground=COLORS["normal"])
        self.log_message(
            "[SYSTEM] Home-NIDS v2.9 SOC Workstation Initialized. SQLite WAL Storage Online.\n",
            "info",
        )

    def log_message(self, message: str, tag: str = None):
        self.log_area.configure(state="normal")
        if tag is None:
            if "[CRITICAL]" in message or "[HIGH]" in message or "[ALERT]" in message or "[ERROR]" in message:
                tag = "alert"
            elif "[MEDIUM]" in message or "[WARNING]" in message or "[SIMULATED]" in message:
                tag = "warn"
            elif "[DNS]" in message or "[HTTP]" in message or "[SYSTEM]" in message or "[REPORT]" in message:
                tag = "info"
            else:
                tag = "ok"
        self.log_area.insert(tk.END, message, tag)
        # Cap console buffer at 250 lines so Tkinter text layout never lags
        line_count = int(self.log_area.index("end-1c").split(".")[0])
        if line_count > 250:
            self.log_area.delete("1.0", f"{line_count - 200}.0")
        self.log_area.see(tk.END)
        self.log_area.configure(state="disabled")

    def clear_logs(self):
        self.log_area.configure(state="normal")
        self.log_area.delete("1.0", tk.END)
        self.log_area.configure(state="disabled")

    def update_incident_stream(self, alerts):
        for item in self.incident_tree.get_children():
            self.incident_tree.delete(item)
        for a in reversed(alerts[-18:]):
            is_sim = bool(a.get("is_simulated", False))
            sev = str(a.get("severity", "LOW")).upper()
            tag = "simulated" if is_sim else sev.lower()
            self.incident_tree.insert(
                "",
                tk.END,
                values=(
                    str(a.get("timestamp", ""))[11:19],
                    "SIM" if is_sim else "REAL",
                    sev,
                    a.get("alert_type", "UNKNOWN"),
                    a.get("src_ip", ""),
                    a.get("dst_ip", ""),
                ),
                tags=(tag,),
            )

    def draw_line_chart(self, values):
        c = self.line_canvas
        c.delete("all")
        w = max(c.winfo_width(), 380)
        h = max(c.winfo_height(), 145)
        pad_l, pad_r, pad_t, pad_b = 38, 16, 16, 22

        max_val = max(max(values) if values else 1, 10)
        for i in range(4):
            y = pad_t + (h - pad_t - pad_b) * (i / 3)
            lbl_val = int(round(max_val * (1 - i / 3)))
            c.create_line(pad_l, y, w - pad_r, y, fill="#162235", dash=(2, 3))
            c.create_text(pad_l - 6, y, text=str(lbl_val), anchor=tk.E, fill=COLORS["text_secondary"], font=FONTS["mono_sm"])

        if not values or len(values) < 2:
            return

        step_x = (w - pad_l - pad_r) / (len(values) - 1)
        pts = []
        for idx, v in enumerate(values):
            x = pad_l + idx * step_x
            ratio = min(1.0, max(0.0, v / max_val))
            y = (h - pad_b) - ratio * (h - pad_t - pad_b)
            pts.append((x, y))

        poly_pts = [pad_l, h - pad_b]
        for x, y in pts:
            poly_pts.extend([x, y])
        poly_pts.extend([pts[-1][0], h - pad_b])
        c.create_polygon(*poly_pts, fill="#0F2942", outline="")

        flat = [coord for pt in pts for coord in pt]
        c.create_line(*flat, fill=COLORS["accent_cyan"], width=2)

        lx, ly = pts[-1]
        c.create_oval(lx - 3, ly - 3, lx + 3, ly + 3, fill=COLORS["accent_cyan"], outline="#ffffff")
        c.create_text(
            w - pad_r,
            pad_t - 4,
            text=f"LIVE: {values[-1]} PKT/S  |  PEAK: {max(values)} PKT/S",
            anchor=tk.NE,
            fill=COLORS["accent_cyan"],
            font=FONTS["mono_sm"],
        )

    def draw_bar_chart(self, counts_dict):
        c = self.bar_canvas
        c.delete("all")
        w = max(c.winfo_width(), 280)
        h = max(c.winfo_height(), 145)

        items = [
            ("TCP", counts_dict.get("TCP", 0), COLORS["accent_blue"]),
            ("UDP", counts_dict.get("UDP", 0), COLORS["accent_cyan"]),
            ("DNS", counts_dict.get("DNS", 0), COLORS["medium"]),
            ("HTTP", counts_dict.get("HTTP", 0), COLORS["normal"]),
            ("FTP", counts_dict.get("FTP", 0), COLORS["accent_teal"]),
            ("ALERTS", counts_dict.get("ALERTS", 0), COLORS["critical"]),
        ]
        max_v = max([v for _, v, _ in items] + [1])

        row_h = (h - 14) / len(items)
        bar_l = 62
        bar_r = w - 58

        for idx, (label, val, col) in enumerate(items):
            cy = 8 + idx * row_h + row_h / 2
            c.create_text(10, cy, text=label, anchor=tk.W, fill=COLORS["text_secondary"], font=FONTS["mono_sm"])
            c.create_rectangle(bar_l, cy - 5, bar_r, cy + 5, fill="#131C2B", outline=COLORS["border"], width=1)
            fill_w = max(3, (bar_r - bar_l) * (val / max_v)) if val > 0 else 0
            if fill_w > 0:
                c.create_rectangle(bar_l, cy - 5, bar_l + fill_w, cy + 5, fill=col, outline="")
            c.create_text(w - 10, cy, text=f"{val:,}", anchor=tk.E, fill=COLORS["text_primary"], font=FONTS["mono_sm"])


class AlertsFrame(tk.Frame):
    """Enterprise SOC Security & ML Threat Alerts Forensic Workstation."""

    def __init__(self, master):
        super().__init__(master, bg=COLORS["bg_root"])
        self.filter_var = tk.StringVar(value="ALL")
        self.class_var = tk.StringVar(value="ALL")
        self.search_var = tk.StringVar(value="")
        self.page_size_var = tk.IntVar(value=50)
        self.current_page = 1
        self.total_pages = 1
        self._page_items = []

        _, right = create_page_header(
            self,
            "Threat & ML Alert Forensics",
            "Indexed SQLite alert history, severity filtering, and structured detection evidence inspector",
        )

        for sev in ("ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"):
            tk.Radiobutton(
                right,
                text=sev,
                variable=self.filter_var,
                value=sev,
                command=self._on_filter_change,
                bg=COLORS["bg_root"],
                fg=COLORS["text_secondary"],
                selectcolor=COLORS["bg_card"],
                activebackground=COLORS["bg_root"],
                activeforeground=COLORS["accent_cyan"],
                font=FONTS["body_bold"],
            ).pack(side=tk.LEFT, padx=3)

        tk.Button(
            right,
            text="Refresh",
            command=self.refresh_alerts,
            bg=COLORS["accent_blue"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=4,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=6)

        tk.Button(
            right,
            text="Clear Alerts",
            command=self.handle_clear,
            bg=COLORS["critical"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=4,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=2)

        # Classification & Search Toolbar
        filter_bar = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=8,
        )
        filter_bar.pack(fill=tk.X, padx=16, pady=(0, 8))

        tk.Label(
            filter_bar, text="CLASSIFICATION:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).pack(side=tk.LEFT, padx=(0, 6))
        cls_combo = ttk.Combobox(
            filter_bar,
            textvariable=self.class_var,
            values=("ALL", "CONFIRMED_THREAT", "SUSPICIOUS_ACTIVITY", "SIMULATED_EVENT"),
            state="readonly",
            width=22,
        )
        cls_combo.pack(side=tk.LEFT, padx=(0, 14))
        cls_combo.bind("<<ComboboxSelected>>", lambda _e: self._on_filter_change())

        tk.Label(
            filter_bar, text="FORENSIC QUERY (IP / PROTO / REASON):", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).pack(side=tk.LEFT, padx=(0, 6))
        search_ent = tk.Entry(
            filter_bar,
            textvariable=self.search_var,
            font=FONTS["mono"],
            bg=COLORS["bg_input"],
            fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"],
            relief=tk.FLAT,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            width=28,
        )
        search_ent.pack(side=tk.LEFT, ipady=3, padx=(0, 8))
        search_ent.bind("<Return>", lambda _e: self._on_filter_change())

        tk.Button(
            filter_bar,
            text="Execute Filter",
            command=self._on_filter_change,
            bg=COLORS["accent_teal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=3,
            cursor="hand2",
        ).pack(side=tk.LEFT)

        table_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        table_card.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 6))
        tk.Frame(table_card, bg=COLORS["critical"], height=2).pack(fill=tk.X, side=tk.TOP)

        cols = ("timestamp", "type", "class", "severity", "proto", "src_ip", "dst_ip", "confidence", "details")
        self.tree = ttk.Treeview(table_card, columns=cols, show="headings", style="Dark.Treeview")
        configure_tree_severity_tags(self.tree)

        self.tree.heading("timestamp", text="TIMESTAMP")
        self.tree.heading("type", text="ALERT TYPE")
        self.tree.heading("class", text="CLASSIFICATION")
        self.tree.heading("severity", text="SEVERITY")
        self.tree.heading("proto", text="PROTO")
        self.tree.heading("src_ip", text="SOURCE IP")
        self.tree.heading("dst_ip", text="DESTINATION IP")
        self.tree.heading("confidence", text="CONFIDENCE")
        self.tree.heading("details", text="DETECTION REASON / EVIDENCE")

        self.tree.column("timestamp", width=135)
        self.tree.column("type", width=145)
        self.tree.column("class", width=135, anchor=tk.CENTER)
        self.tree.column("severity", width=80, anchor=tk.CENTER)
        self.tree.column("proto", width=65, anchor=tk.CENTER)
        self.tree.column("src_ip", width=110)
        self.tree.column("dst_ip", width=110)
        self.tree.column("confidence", width=85, anchor=tk.CENTER)
        self.tree.column("details", width=265)

        self.tree.bind("<<TreeviewSelect>>", self._on_select_alert)

        sb = ttk.Scrollbar(table_card, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscroll=sb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=1, pady=1)
        sb.pack(side=tk.RIGHT, fill=tk.Y)

        # Phase 3.3 Split Forensic Workbench: 10-Point Explainable Alert Playbook + Defensible Incident Correlation
        forensic_split = tk.Frame(self, bg=COLORS["bg_root"])
        forensic_split.pack(fill=tk.BOTH, expand=False, padx=16, pady=(0, 6))
        forensic_split.columnconfigure(0, weight=3)
        forensic_split.columnconfigure(1, weight=2)

        # Left: 10-Point Explainable Alert & Response Playbook
        exp_card = tk.Frame(
            forensic_split,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        exp_card.grid(row=0, column=0, sticky="nsew", padx=(0, 5))
        tk.Frame(exp_card, bg=COLORS["accent_cyan"], height=2).pack(fill=tk.X, side=tk.TOP)

        tk.Label(
            exp_card,
            text="EXPLAINABLE ALERT ANALYSIS & RECOMMENDED RESPONSE PLAYBOOK",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["kpi_label"],
            padx=10,
            pady=4,
        ).pack(anchor=tk.W)

        self.explain_text = scrolledtext.ScrolledText(
            exp_card,
            wrap=tk.WORD,
            font=FONTS["mono_sm"],
            bg=COLORS["bg_root"],
            fg=COLORS["text_primary"],
            relief=tk.FLAT,
            height=8,
        )
        self.explain_text.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 6))
        self.explain_text.insert(
            tk.END,
            "Select an alert row above to inspect full 10-point explainability analysis, confidence rationale, and recommended response steps.",
        )
        self.explain_text.configure(state="disabled")

        # Right: Attack Investigation & Correlated Incidents
        corr_card = tk.Frame(
            forensic_split,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        corr_card.grid(row=0, column=1, sticky="nsew", padx=(5, 0))
        tk.Frame(corr_card, bg=COLORS["accent_teal"], height=2).pack(fill=tk.X, side=tk.TOP)

        corr_head = tk.Frame(corr_card, bg=COLORS["bg_card"], padx=10, pady=4)
        corr_head.pack(fill=tk.X)
        tk.Label(
            corr_head,
            text="CORRELATED INCIDENTS (5-MIN WINDOW)",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_teal"],
            font=FONTS["kpi_label"],
        ).pack(side=tk.LEFT)
        tk.Button(
            corr_head,
            text="Reset Correlation Filter",
            command=self._reset_incident_filter,
            bg=COLORS["bg_sidebar"],
            fg=COLORS["text_secondary"],
            font=FONTS["mono_sm"],
            relief=tk.FLAT,
            padx=6,
            cursor="hand2",
        ).pack(side=tk.RIGHT)

        c_cols = ("inc_id", "origin", "sev", "actor", "events", "rule")
        self.corr_tree = ttk.Treeview(corr_card, columns=c_cols, show="headings", style="Dark.Treeview", height=6)
        configure_tree_severity_tags(self.corr_tree)
        self.corr_tree.heading("inc_id", text="ID")
        self.corr_tree.heading("origin", text="MODE")
        self.corr_tree.heading("sev", text="MAX SEV")
        self.corr_tree.heading("actor", text="ACTOR / TARGET")
        self.corr_tree.heading("events", text="HITS")
        self.corr_tree.heading("rule", text="CORRELATION BASIS")

        self.corr_tree.column("inc_id", width=68, anchor=tk.CENTER)
        self.corr_tree.column("origin", width=55, anchor=tk.CENTER)
        self.corr_tree.column("sev", width=65, anchor=tk.CENTER)
        self.corr_tree.column("actor", width=110)
        self.corr_tree.column("events", width=50, anchor=tk.CENTER)
        self.corr_tree.column("rule", width=180)
        self.corr_tree.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)
        self.corr_tree.bind("<<TreeviewSelect>>", self._on_select_incident)
        self._correlated_incidents = []

        # Pagination Bar
        pager = tk.Frame(self, bg=COLORS["bg_root"])
        pager.pack(fill=tk.X, padx=16, pady=(0, 12))

        tk.Button(
            pager, text="Prev Page", command=self._prev_page,
            bg=COLORS["bg_card"], fg=COLORS["text_primary"], font=FONTS["body_bold"],
            relief=tk.FLAT, padx=10, pady=3, cursor="hand2"
        ).pack(side=tk.LEFT)

        self.page_info_var = tk.StringVar(value="Page 1 of 1 (Total: 0)")
        tk.Label(
            pager, textvariable=self.page_info_var,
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
        ps_combo = ttk.Combobox(pager, textvariable=self.page_size_var, values=(50, 100, 250), state="readonly", width=6)
        ps_combo.pack(side=tk.RIGHT)
        ps_combo.bind("<<ComboboxSelected>>", lambda _e: self._on_filter_change())

        self.refresh_alerts()

    def _on_filter_change(self):
        self.current_page = 1
        self.refresh_alerts()

    def _prev_page(self):
        if self.current_page > 1:
            self.current_page -= 1
            self.refresh_alerts()

    def _next_page(self):
        if self.current_page < self.total_pages:
            self.current_page += 1
            self.refresh_alerts()

    def _reset_incident_filter(self):
        self.search_var.set("")
        self._on_filter_change()

    def _on_select_incident(self, _event):
        sel = self.corr_tree.selection()
        if not sel:
            return
        idx = self.corr_tree.index(sel[0])
        if 0 <= idx < len(self._correlated_incidents):
            inc = self._correlated_incidents[idx]
            ip = inc.get("src_ip") if inc.get("src_ip") != "-" else inc.get("dst_ip", "")
            if ip and ip != "-":
                self.search_var.set(ip)
                self._on_filter_change()

    def _on_select_alert(self, _event):
        sel = self.tree.selection()
        if not sel:
            return
        idx = self.tree.index(sel[0])
        if 0 <= idx < len(self._page_items):
            a = self._page_items[idx]
            exp = explain_alert(a)
            report = (
                f"1. WHAT HAPPENED     : {exp['what_happened']}\n"
                f"2. WHEN IT HAPPENED  : {exp['when_happened']}\n"
                f"3. SOURCE -> TARGET  : {exp['src_dst']}\n"
                f"4. DETECTOR / RULE   : {exp['detector_name']}\n"
                f"5. EVIDENCE          : {exp['supporting_evidence']}\n"
                f"6. WHY SUSPICIOUS    : {exp['why_suspicious']}\n"
                f"7. SEVERITY & CLASS  : {exp['severity_and_class']}\n"
                f"8. CONFIDENCE & NOTE : {exp['confidence_explanation']}\n"
                f"9. EVENT ORIGIN      : {exp['origin_mode']}\n"
                f"10. RECOMMENDED ACTION:\n{exp['recommended_response']}"
            )
            self.explain_text.configure(state="normal")
            self.explain_text.delete("1.0", tk.END)
            self.explain_text.insert(tk.END, report)
            self.explain_text.configure(state="disabled")

    def handle_clear(self):
        if messagebox.askyesno("Clear Alerts", "Clear all recorded security alerts?"):
            clear_security_alerts()
            get_db().insert_audit_log("ALERTS_CLEARED", "security_alerts", "SUCCESS", "Operator cleared alert history")
            self.current_page = 1
            self.refresh_alerts()

    def refresh_alerts(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        res = load_alerts_paginated(
            page=self.current_page,
            page_size=int(self.page_size_var.get() or 50),
            severity=self.filter_var.get(),
            classification=self.class_var.get(),
            search=self.search_var.get(),
        )
        self.current_page = res["page"]
        self.total_pages = res["total_pages"]
        self._page_items = res["items"]
        self.page_info_var.set(f"PAGE {res['page']} OF {res['total_pages']}  |  TOTAL MATCHING: {res['total']:,}")

        for alert in self._page_items:
            is_sim = bool(alert.get("is_simulated", False))
            sev = str(alert.get("severity", "LOW")).upper()
            cls = alert.get("classification", "SIMULATED_EVENT" if is_sim else "CONFIRMED_THREAT")
            proto = str(alert.get("protocol", "IP")).upper()
            conf = alert.get("confidence")
            conf_str = f"{float(conf) * 100:.0f}%" if conf is not None else "Rule (100%)"
            details = alert.get("details") or ""
            hits = alert.get("hit_count", 1)
            if hits > 1:
                details = f"[x{hits}] {details}"
            tag = "simulated" if is_sim else sev.lower()

            self.tree.insert(
                "",
                tk.END,
                values=(
                    str(alert.get("timestamp", ""))[:19],
                    alert.get("alert_type", "UNKNOWN"),
                    cls,
                    sev,
                    proto,
                    alert.get("src_ip", ""),
                    alert.get("dst_ip", ""),
                    conf_str,
                    details,
                ),
                tags=(tag,),
            )

        # Populate Correlated Incidents table
        for item in self.corr_tree.get_children():
            self.corr_tree.delete(item)
        self._correlated_incidents = correlate_incidents(load_alerts(limit=400))
        for inc in self._correlated_incidents[:40]:
            actor = inc["src_ip"] if inc["src_ip"] != "-" else inc["dst_ip"]
            tag = "simulated" if inc["origin"] == "SIMULATED" else inc["max_severity"].lower()
            self.corr_tree.insert(
                "",
                tk.END,
                values=(
                    inc["incident_id"],
                    "SIM" if inc["origin"] == "SIMULATED" else "REAL",
                    inc["max_severity"],
                    actor,
                    f"{inc['event_count']} ({inc['total_hits']})",
                    inc["correlation_rule"],
                ),
                tags=(tag,),
            )

        if self._page_items:
            first_id = self.tree.get_children()
            if first_id:
                self.tree.selection_set(first_id[0])
                self._on_select_alert(None)


class ProtocolGeoFrame(tk.Frame):
    """Enterprise SOC Protocol DPI (DNS/HTTP/FTP) and IP Geolocation Intelligence Page."""

    def __init__(self, master):
        super().__init__(master, bg=COLORS["bg_root"])

        _, right = create_page_header(
            self,
            "Protocol DPI & Global GeoIP Intelligence",
            "Application-layer HTTP/FTP/DNS payload dissection and cloud service ASN attribution",
        )

        tk.Button(
            right,
            text="Refresh Intelligence",
            command=self.refresh_data,
            bg=COLORS["accent_blue"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.RIGHT)

        proto_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        proto_card.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 8))
        tk.Frame(proto_card, bg=COLORS["accent_cyan"], height=2).pack(fill=tk.X, side=tk.TOP)

        tk.Label(
            proto_card,
            text="DNS QUERIES & HTTP / FTP APPLICATION LAYER INSPECTION",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["section"],
            padx=10,
            pady=6,
        ).pack(anchor=tk.W)

        p_cols = ("protocol", "src_ip", "dst_ip", "device", "summary")
        self.proto_tree = ttk.Treeview(proto_card, columns=p_cols, show="headings", style="Dark.Treeview", height=8)
        self.proto_tree.heading("protocol", text="PROTOCOL")
        self.proto_tree.heading("src_ip", text="SOURCE IP")
        self.proto_tree.heading("dst_ip", text="DEST IP / SERVER")
        self.proto_tree.heading("device", text="ENDPOINT / PORT")
        self.proto_tree.heading("summary", text="INSPECTED APPLICATION PAYLOAD")

        self.proto_tree.column("protocol", width=95, anchor=tk.CENTER)
        self.proto_tree.column("src_ip", width=130)
        self.proto_tree.column("dst_ip", width=130)
        self.proto_tree.column("device", width=150)
        self.proto_tree.column("summary", width=450)
        self.proto_tree.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)

        geo_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        geo_card.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 14))
        tk.Frame(geo_card, bg=COLORS["accent_teal"], height=2).pack(fill=tk.X, side=tk.TOP)

        tk.Label(
            geo_card,
            text="GLOBAL IP GEOLOCATION, CLOUD SERVICE & ASN INTELLIGENCE CACHE",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_teal"],
            font=FONTS["section"],
            padx=10,
            pady=6,
        ).pack(anchor=tk.W)

        g_cols = ("ip", "service", "country", "city", "isp", "org", "scope")
        self.geo_tree = ttk.Treeview(geo_card, columns=g_cols, show="headings", style="Dark.Treeview", height=7)
        self.geo_tree.heading("ip", text="IP ADDRESS")
        self.geo_tree.heading("service", text="DETECTED SERVICE")
        self.geo_tree.heading("country", text="COUNTRY")
        self.geo_tree.heading("city", text="CITY / REGION")
        self.geo_tree.heading("isp", text="ISP / CARRIER")
        self.geo_tree.heading("org", text="ORGANIZATION")
        self.geo_tree.heading("scope", text="SCOPE")

        self.geo_tree.column("ip", width=125)
        self.geo_tree.column("service", width=175)
        self.geo_tree.column("country", width=130)
        self.geo_tree.column("city", width=120)
        self.geo_tree.column("isp", width=155)
        self.geo_tree.column("org", width=170)
        self.geo_tree.column("scope", width=105, anchor=tk.CENTER)
        self.geo_tree.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)

        self.refresh_data()

    def refresh_data(self):
        for item in self.proto_tree.get_children():
            self.proto_tree.delete(item)
        for item in self.geo_tree.get_children():
            self.geo_tree.delete(item)

        for ev in reversed(load_protocol_events()[-60:]):
            ptype = ev.get("type", "TCP")
            summary = ""
            if "http" in ev:
                h = ev["http"]
                summary = f"{h.get('method', 'HTTP')} {h.get('host', '')}{h.get('url', '')} (UA: {h.get('user_agent', 'N/A')})"
            elif "ftp" in ev:
                f = ev["ftp"]
                summary = f"CMD: {f.get('command', '')} | Resp: {f.get('response', '')}"
            self.proto_tree.insert(
                "",
                tk.END,
                values=(
                    ptype,
                    ev.get("source_ip", ""),
                    ev.get("destination_ip", ""),
                    f"Port {ev.get('port', '')}",
                    summary,
                ),
            )

        for dns in reversed(load_dns_data()[-60:]):
            qtype = dns.get("query_type", "A")
            self.proto_tree.insert(
                "",
                tk.END,
                values=(
                    f"DNS ({qtype})",
                    dns.get("ip", ""),
                    dns.get("dns_server", ""),
                    dns.get("device", "Unknown"),
                    f"Query: {dns.get('domain', '')}",
                ),
            )

        geo_path = os.path.join(PROJECT_ROOT, "data", "geolocation.json")
        if os.path.exists(geo_path):
            try:
                with open(geo_path, "r", encoding="utf-8") as f:
                    geo_data = json.load(f)
                for ip, info in geo_data.items():
                    scope = "Private LAN" if info.get("is_private") else "Public WAN"
                    svc = info.get("service") or ("LAN Device" if info.get("is_private") else info.get("org", "Public IP"))
                    self.geo_tree.insert(
                        "",
                        tk.END,
                        values=(
                            ip,
                            svc,
                            f"{info.get('country', '')} ({info.get('country_code', '')})",
                            info.get("city", ""),
                            info.get("isp", ""),
                            info.get("org", ""),
                            scope,
                        ),
                    )
            except Exception:
                pass


class HomeNIDSGUI:
    """Enterprise SOC Workstation Root Controller (Home-NIDS v2.9)."""

    def __init__(self, master: tk.Tk):
        self.master = master
        self.master.title("Home-NIDS v2.9 — Enterprise SOC Network Intrusion Detection Workstation")
        self.master.geometry("1340x820")
        self.master.minsize(1120, 700)
        self.master.configure(bg=COLORS["bg_root"])
        apply_soc_style(self.master)

        self.exporter = ReportExporter()
        self.discovery_manager = NetworkDiscoveryManager()
        self.router_manager = RouterManager()
        self.score_engine = SecurityScoreEngine()
        self.inproc_engine: NIDSEngine = None
        self.is_running = False
        self._last_pkt_count = 0
        self._last_rendered_db_ver = -1
        self._log_queue = []
        self._log_queue_lock = threading.Lock()

        # ==============================================================
        # 1. TOP GLOBAL TELEMETRY & COMMAND HEADER BAR
        # ==============================================================
        self.top_bar = tk.Frame(
            master,
            bg=COLORS["bg_sidebar"],
            height=52,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.top_bar.pack(side=tk.TOP, fill=tk.X)
        self.top_bar.pack_propagate(False)

        brand_box = tk.Frame(self.top_bar, bg=COLORS["bg_sidebar"], padx=14)
        brand_box.pack(side=tk.LEFT, fill=tk.Y)
        tk.Label(
            brand_box,
            text="HOME-NIDS // SOC CONSOLE v2.9",
            bg=COLORS["bg_sidebar"],
            fg=COLORS["accent_cyan"],
            font=FONTS["brand"],
        ).pack(side=tk.LEFT, pady=12)

        # Center Status & Threat Level Badges
        center_badges = tk.Frame(self.top_bar, bg=COLORS["bg_sidebar"])
        center_badges.pack(side=tk.LEFT, padx=16)

        self.status_var = tk.StringVar(value="ENGINE: STANDBY")
        self.status_lbl = tk.Label(
            center_badges,
            textvariable=self.status_var,
            bg=COLORS["bg_card"],
            fg=COLORS["text_secondary"],
            font=FONTS["mono_bold"],
            padx=10,
            pady=4,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.status_lbl.pack(side=tk.LEFT, padx=4)

        self.threat_level_var = tk.StringVar(value="POSTURE: NORMAL")
        self.threat_level_lbl = tk.Label(
            center_badges,
            textvariable=self.threat_level_var,
            bg="#143828",
            fg=COLORS["normal"],
            font=FONTS["mono_bold"],
            padx=10,
            pady=4,
            highlightbackground=COLORS["normal"],
            highlightthickness=1,
        )
        self.threat_level_lbl.pack(side=tk.LEFT, padx=4)

        self.rate_ticker_var = tk.StringVar(value="RATE: 0 PKT/S  |  DB: SQLITE WAL")
        tk.Label(
            center_badges,
            textvariable=self.rate_ticker_var,
            bg=COLORS["bg_sidebar"],
            fg=COLORS["text_secondary"],
            font=FONTS["mono_sm"],
            padx=8,
        ).pack(side=tk.LEFT, padx=4)

        # Right Command Controls
        cmd_box = tk.Frame(self.top_bar, bg=COLORS["bg_sidebar"], padx=14)
        cmd_box.pack(side=tk.RIGHT, fill=tk.Y)

        self.notif_btn_var = tk.StringVar(value="NOTIFICATIONS [0]")
        tk.Button(
            cmd_box,
            textvariable=self.notif_btn_var,
            command=lambda: self.show_page("notifications"),
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["mono_bold"],
            relief=tk.FLAT,
            padx=10,
            pady=4,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=4, pady=10)

        self.start_btn = tk.Button(
            cmd_box,
            text="START CAPTURE",
            command=self.start_nids,
            bg=COLORS["normal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=4,
            cursor="hand2",
        )
        self.start_btn.pack(side=tk.LEFT, padx=3, pady=10)

        self.sim_btn = tk.Button(
            cmd_box,
            text="SIMULATE",
            command=self.start_simulation,
            bg=COLORS["accent_teal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=4,
            cursor="hand2",
        )
        self.sim_btn.pack(side=tk.LEFT, padx=3, pady=10)

        self.stop_btn = tk.Button(
            cmd_box,
            text="STOP CAPTURE",
            command=self.stop_nids,
            state=tk.DISABLED,
            bg=COLORS["critical"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=4,
            cursor="hand2",
        )
        self.stop_btn.pack(side=tk.LEFT, padx=3, pady=10)

        # ==============================================================
        # 2. MAIN WORKSPACE: LEFT NAVIGATION RAIL + CONTENT AREA
        # ==============================================================
        body_wrap = tk.Frame(master, bg=COLORS["bg_root"])
        body_wrap.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        self.sidebar = tk.Frame(
            body_wrap,
            width=225,
            bg=COLORS["bg_sidebar"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.sidebar.pack(side=tk.LEFT, fill=tk.Y)
        self.sidebar.pack_propagate(False)

        self.nav_buttons = {}
        self.nav_indicators = {}

        nav_groups = [
            ("OPERATIONS & TELEMETRY", [
                ("dashboard", "01  SOC Overview"),
                ("topology", "02  Network Topology"),
                ("timeline", "03  Attack Timeline"),
            ]),
            ("DETECTION & FORENSICS", [
                ("alerts", "04  Threat & ML Alerts"),
                ("protocols", "05  Protocol & GeoIP DPI"),
                ("notifications", "06  Notification Center"),
                ("audit", "07  Security Audit Log"),
            ]),
            ("ASSET & INFRASTRUCTURE", [
                ("discovery", "08  LAN Discovery"),
                ("devices", "09  Asset Registry"),
                ("router", "10  Router Management"),
                ("settings", "11  System Settings"),
            ]),
        ]

        for group_title, items in nav_groups:
            tk.Label(
                self.sidebar,
                text=group_title,
                bg=COLORS["bg_sidebar"],
                fg=COLORS["text_secondary"],
                font=FONTS["kpi_label"],
            ).pack(anchor=tk.W, padx=14, pady=(12, 3))

            for key, label in items:
                row = tk.Frame(self.sidebar, bg=COLORS["bg_sidebar"])
                row.pack(fill=tk.X, padx=8, pady=1)

                ind = tk.Frame(row, bg=COLORS["bg_sidebar"], width=3, height=28)
                ind.pack(side=tk.LEFT, fill=tk.Y)

                btn = tk.Button(
                    row,
                    text=label,
                    command=lambda k=key: self.show_page(k),
                    bg=COLORS["bg_sidebar"],
                    fg=COLORS["text_secondary"],
                    activebackground=COLORS["bg_card"],
                    activeforeground=COLORS["text_primary"],
                    font=FONTS["body_bold"],
                    relief=tk.FLAT,
                    anchor=tk.W,
                    padx=10,
                    pady=5,
                    cursor="hand2",
                )
                btn.pack(side=tk.LEFT, fill=tk.X, expand=True)
                self.nav_buttons[key] = btn
                self.nav_indicators[key] = ind

        # Bottom Export Strip in Sidebar
        exp_box = tk.Frame(self.sidebar, bg=COLORS["bg_sidebar"], padx=10, pady=10)
        exp_box.pack(side=tk.BOTTOM, fill=tk.X)
        tk.Label(
            exp_box,
            text="COMPLIANCE EXPORT",
            bg=COLORS["bg_sidebar"],
            fg=COLORS["text_secondary"],
            font=FONTS["kpi_label"],
        ).pack(anchor=tk.W, pady=(0, 4))

        exp_row = tk.Frame(exp_box, bg=COLORS["bg_sidebar"])
        exp_row.pack(fill=tk.X)
        for fmt, label in [("html", "HTML"), ("json", "JSON"), ("csv", "CSV")]:
            tk.Button(
                exp_row,
                text=label,
                command=lambda f=fmt: self.export_report(f),
                bg=COLORS["bg_card"],
                fg=COLORS["accent_cyan"],
                font=FONTS["mono_bold"],
                relief=tk.FLAT,
                pady=4,
                cursor="hand2",
            ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=2)

        # Content Area
        self.content_area = tk.Frame(body_wrap, bg=COLORS["bg_root"])
        self.content_area.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self.pages = {
            "dashboard": DashboardFrame(self.content_area, self),
            "topology": NetworkTopologyFrame(self.content_area, self.discovery_manager, self.router_manager),
            "timeline": AttackTimelineFrame(self.content_area),
            "alerts": AlertsFrame(self.content_area),
            "protocols": ProtocolGeoFrame(self.content_area),
            "notifications": NotificationCenterFrame(
                self.content_area,
                on_navigate_alert=lambda: self.show_page("alerts"),
                on_open_target=self._open_notification_target,
            ),
            "audit": SecurityAuditLogFrame(self.content_area),
            "discovery": DeviceDiscoveryFrame(self.content_area, self.discovery_manager, self.router_manager),
            "devices": DeviceManagerFrame(self.content_area),
            "router": RouterManagementFrame(self.content_area, self.router_manager),
            "settings": SettingsFrame(self.content_area),
        }

        self.show_page("dashboard")
        self._schedule_ui_refresh()
        self.pages["router"].detect_async()
        self.pages["discovery"].run_scan_async()

    def update_capture_buttons(self, running: bool):
        if running:
            self.start_btn.configure(state=tk.DISABLED)
            self.sim_btn.configure(state=tk.DISABLED)
            self.stop_btn.configure(state=tk.NORMAL)
        else:
            self.start_btn.configure(state=tk.NORMAL)
            self.sim_btn.configure(state=tk.NORMAL)
            self.stop_btn.configure(state=tk.DISABLED)

    def _open_notification_target(self, category: str, target_ip: str):
        cat = str(category or "").upper()
        if "DEVICE" in cat:
            self.show_page("discovery")
        elif "ROUTER" in cat:
            self.show_page("router")
        else:
            alerts_page: AlertsFrame = self.pages["alerts"]
            if target_ip:
                alerts_page.search_var.set(target_ip)
                alerts_page.current_page = 1
            self.show_page("alerts")

    def show_page(self, page_name: str):
        for name, page in self.pages.items():
            if name == page_name:
                page.pack(fill=tk.BOTH, expand=True)
            else:
                page.pack_forget()

        for name, btn in self.nav_buttons.items():
            ind = self.nav_indicators[name]
            if name == page_name:
                btn.configure(bg=COLORS["bg_card"], fg=COLORS["text_primary"])
                ind.configure(bg=COLORS["accent_cyan"])
            else:
                btn.configure(bg=COLORS["bg_sidebar"], fg=COLORS["text_secondary"])
                ind.configure(bg=COLORS["bg_sidebar"])

        if page_name == "alerts":
            self.pages["alerts"].refresh_alerts()
        elif page_name == "topology":
            self.pages["topology"].render_topology()
        elif page_name == "timeline":
            self.pages["timeline"].refresh_timeline()
        elif page_name == "protocols":
            self.pages["protocols"].refresh_data()
        elif page_name == "notifications":
            self.pages["notifications"].refresh_notifications()
        elif page_name == "audit":
            self.pages["audit"].refresh_audit()
        elif page_name == "discovery":
            self.pages["discovery"]._render_state()
        elif page_name == "devices":
            self.pages["devices"].refresh_list()
        elif page_name == "router":
            self.pages["router"]._sync_ui()
        elif page_name == "settings":
            self.pages["settings"].refresh_db_diagnostics()

    def log_message(self, message: str):
        self.pages["dashboard"].log_message(message)

    def export_report(self, fmt: str):
        try:
            if fmt == "html":
                path = self.exporter.export_html()
                get_db().insert_audit_log("REPORT_EXPORT", path, "SUCCESS", "Exported HTML assessment report")
                self.log_message(f"[REPORT] Exported HTML report to: {path}\n")
                if messagebox.askyesno("HTML Report Exported", f"Saved HTML report to:\n{path}\n\nOpen in browser now?"):
                    webbrowser.open(f"file:///{path.replace(os.sep, '/')}")
            elif fmt == "json":
                path = self.exporter.export_json()
                get_db().insert_audit_log("REPORT_EXPORT", path, "SUCCESS", "Exported JSON assessment report")
                self.log_message(f"[REPORT] Exported JSON report to: {path}\n")
                messagebox.showinfo("JSON Report Exported", f"Saved JSON report to:\n{path}")
            elif fmt == "csv":
                path = self.exporter.export_csv()
                get_db().insert_audit_log("REPORT_EXPORT", path, "SUCCESS", "Exported CSV assessment report")
                self.log_message(f"[REPORT] Exported CSV report to: {path}\n")
                messagebox.showinfo("CSV Report Exported", f"Saved CSV report to:\n{path}")
        except Exception as e:
            messagebox.showerror("Export Error", f"Failed to export report: {e}")

    def start_nids(self):
        if self.is_running:
            return

        os.environ["HOME_NIDS_QUIET"] = "1"
        self.inproc_engine = NIDSEngine(simulation_mode=False)
        self.inproc_engine.is_running = True
        self.is_running = True
        self.status_var.set("ENGINE: LIVE CAPTURE")
        self.status_lbl.configure(fg=COLORS["normal"])
        self.update_capture_buttons(True)
        get_db().insert_audit_log("CAPTURE_CONTROL", "Live NIC Capture", "SUCCESS", "Started live packet capture")
        self.log_message("[SYSTEM] Starting Home-NIDS v2.9 Live Packet Capture...\n")

        def _capture_worker():
            from scapy.all import sniff, conf
            conf.verb = 0
            try:
                sniff(
                    prn=lambda pkt: self._on_packet_captured(pkt),
                    store=False,
                    stop_filter=lambda _: not self.is_running,
                )
            except Exception as e:
                self.master.after(
                    0,
                    self.log_message,
                    f"[WARNING] Live NIC capture requires Administrator / Npcap ({e}). Switching to Simulation Mode.\n",
                )
                self.master.after(0, self._fallback_to_simulation)

        threading.Thread(target=_capture_worker, daemon=True).start()

    def _fallback_to_simulation(self):
        if self.inproc_engine:
            self.inproc_engine.simulation_mode = True
        self.status_var.set("ENGINE: SIMULATION MODE")
        self.status_lbl.configure(fg=COLORS["accent_teal"])
        self._run_simulation_loop()

    def start_simulation(self):
        if self.is_running:
            return

        os.environ["HOME_NIDS_QUIET"] = "1"
        self.inproc_engine = NIDSEngine(simulation_mode=True)
        self.inproc_engine.is_running = True
        self.is_running = True
        self.status_var.set("ENGINE: SIMULATION MODE")
        self.status_lbl.configure(fg=COLORS["accent_teal"])
        self.update_capture_buttons(True)
        get_db().insert_audit_log("CAPTURE_CONTROL", "Simulation Engine", "SUCCESS", "Started traffic simulation")
        self.log_message(
            "[SIMULATOR] Started Home-NIDS v2.9 Simulation Mode (simulated events are tagged and excluded from real threats).\n"
        )
        self._run_simulation_loop()

    def _run_simulation_loop(self):
        def _sim_worker():
            devices_cfg = load_devices()
            known_entries = list(devices_cfg.items())
            external_ips = [
                "8.8.8.8", "1.1.1.1", "142.250.190.46",
                "52.96.165.130", "140.82.121.4", "104.16.132.229",
            ]
            domains = [
                "youtube.com",
                "mail.google.com",
                "drive.google.com",
                "outlook.office365.com",
                "github.com",
                "cloudflare.com",
                "c2-exfil-payload.xyz",
            ]
            tick = 0

            while self.is_running and self.inproc_engine:
                tick += 1
                mac, dev = random.choice(known_entries)
                dev_ip = dev.get("ip", "192.168.100.90")
                ext_ip = random.choice(external_ips)

                for _ in range(random.randint(3, 7)):
                    pkt = (
                        Ether(src=mac, dst="aa:bb:cc:11:22:33")
                        / IP(src=dev_ip, dst=ext_ip)
                        / TCP(sport=random.randint(40000, 60000), dport=443, flags="PA")
                        / Raw(load=b"TLSv1.3 Encrypted Application Data" * random.randint(2, 12))
                    )
                    self._on_packet_captured(pkt)

                dom = random.choice(domains)
                dns_pkt = (
                    Ether(src=mac, dst="aa:bb:cc:11:22:33")
                    / IP(src=dev_ip, dst="8.8.8.8")
                    / UDP(sport=random.randint(49152, 65500), dport=53)
                    / DNS(rd=1, qd=DNSQR(qname=dom, qtype=1))
                )
                self._on_packet_captured(dns_pkt)

                if tick % 3 == 0:
                    http_pkt = (
                        Ether(src=mac, dst="aa:bb:cc:11:22:33")
                        / IP(src=dev_ip, dst=ext_ip)
                        / TCP(sport=51234, dport=80, flags="PA")
                        / Raw(
                            load=b"GET /api/v1/status HTTP/1.1\r\nHost: service.local\r\nUser-Agent: HomeNIDS-Agent/2.9\r\n\r\n"
                        )
                    )
                    self._on_packet_captured(http_pkt)

                if tick % 5 == 0:
                    sqli_pkt = (
                        Ether(src="de:ad:be:ef:00:99", dst=mac)
                        / IP(src="10.0.0.99", dst=dev_ip)
                        / TCP(sport=59999, dport=80, flags="PA")
                        / Raw(
                            load=b"GET /login.php?user=admin%27%20UNION%20SELECT%201,password-- HTTP/1.1\r\nHost: router.local\r\nUser-Agent: sqlmap/1.7\r\n\r\n"
                        )
                    )
                    self._on_packet_captured(sqli_pkt)

                if tick % 7 == 0:
                    for p in range(20, 32):
                        syn_pkt = (
                            Ether(src="de:ad:be:ef:00:88", dst=mac)
                            / IP(src="192.168.100.250", dst=dev_ip)
                            / TCP(sport=44444, dport=p, flags="S")
                        )
                        self._on_packet_captured(syn_pkt)

                for _ in range(10):
                    if not self.is_running:
                        break
                    threading.Event().wait(0.1)

        threading.Thread(target=_sim_worker, daemon=True).start()

    def _on_packet_captured(self, pkt):
        if not self.is_running or not self.inproc_engine:
            return
        res = self.inproc_engine.process_packet(pkt)
        analysis = res.get("analysis", {})
        ts_str = datetime.now().strftime("%H:%M:%S")

        if analysis.get("ml_threats"):
            is_sim = bool(self.inproc_engine and self.inproc_engine.simulation_mode)
            for t in analysis["ml_threats"]:
                tag = "SIMULATED" if is_sim else f"ML-{t.get('severity')}"
                msg = (
                    f"[{ts_str}] [{tag}] {t.get('type')}: "
                    f"{t.get('description')} (Conf: {float(t.get('confidence', 0))*100:.0f}%)\n"
                )
                with self._log_queue_lock:
                    self._log_queue.append(msg)
        elif analysis.get("dns"):
            d = analysis["dns"]
            msg = f"[{ts_str}] [DNS] {d.get('device')} ({d.get('ip')}) -> {d.get('domain')}\n"
            with self._log_queue_lock:
                self._log_queue.append(msg)
        elif analysis.get("protocol_details", {}).get("http"):
            h = analysis["protocol_details"]["http"]
            msg = f"[{ts_str}] [HTTP] {analysis.get('src_ip')} -> {h.get('method')} {h.get('host', '')}{h.get('url', '')}\n"
            with self._log_queue_lock:
                self._log_queue.append(msg)

    def stop_nids(self):
        if not self.is_running:
            return
        self.is_running = False
        if self.inproc_engine:
            self.inproc_engine.stop()
        self.status_var.set("ENGINE: STOPPED")
        self.status_lbl.configure(fg=COLORS["text_secondary"])
        self.update_capture_buttons(False)
        get_db().insert_audit_log("CAPTURE_CONTROL", "NIDS Engine", "SUCCESS", "Stopped packet capture and flushed metrics")
        self.log_message("[SYSTEM] Stopped Home-NIDS v2.9 capture and flushed metrics to disk.\n")

    def _schedule_ui_refresh(self):
        try:
            # Flush batched packet logs in a single UI write (max 25 lines per tick)
            with self._log_queue_lock:
                if self._log_queue:
                    batch = "".join(self._log_queue[-25:])
                    self._log_queue.clear()
                else:
                    batch = ""
            if batch:
                self.log_message(batch)

            dash: DashboardFrame = self.pages["dashboard"]
            stats = self.inproc_engine.stats if self.inproc_engine else load_engine_stats()
            bw_data = load_bandwidth_data()
            dev_cfg = self.inproc_engine.device_config if self.inproc_engine else load_devices()
            fast_db = get_db().get_dashboard_fast_summary()

            pkts = stats.get("packets_captured", 0)
            bytes_total = stats.get("bytes_total", 0)
            total_mb = bytes_total / (1024 * 1024)
            http_cnt = stats.get("http_requests", 0)
            ftp_cnt = stats.get("ftp_connections", 0)
            dns_cnt = max(stats.get("dns_queries", 0), fast_db["dns_count"])

            pkt_delta = max(0, pkts - self._last_pkt_count) if self._last_pkt_count > 0 else 0
            self._last_pkt_count = pkts

            dash.kpi_vars["packets"].set(f"{pkts:,}")
            dash.kpi_sub_vars["packets"].set(f"{pkt_delta} pkt/s live rate")
            dash.kpi_vars["bandwidth"].set(f"{total_mb:.2f} MB")
            dash.kpi_vars["devices"].set(f"{len(bw_data)} / {len(dev_cfg)}")
            dash.kpi_vars["dpi"].set(f"{dns_cnt:,} / {http_cnt + ftp_cnt}")

            self.rate_ticker_var.set(f"RATE: {pkt_delta} PKT/S  |  DB: SQLITE WAL")

            dash.throughput_history.append(pkt_delta)
            dash.throughput_history = dash.throughput_history[-30:]
            dash.draw_line_chart(dash.throughput_history)

            proto_counts = dict(stats.get("protocol_counts", {}))
            proto_counts["DNS"] = dns_cnt
            proto_counts["HTTP"] = max(proto_counts.get("HTTP", 0), http_cnt)
            proto_counts["FTP"] = max(proto_counts.get("FTP", 0), ftp_cnt)
            proto_counts["ALERTS"] = fast_db["total_alert_count"]
            dash.draw_bar_chart(proto_counts)

            sev_counts = fast_db["sev_counts"]
            real_alert_count = fast_db["real_alert_count"]

            dash.kpi_vars["threats"].set(f"{real_alert_count:,}")
            dash.kpi_sub_vars["threats"].set(
                f"{sev_counts['CRITICAL']} Crit / {sev_counts['HIGH']} High ({sev_counts['SIMULATED']} Sim)"
            )
            for k, sv in dash.sev_vars.items():
                sv.set(f"{k}: {sev_counts[k]}")

            if sev_counts["CRITICAL"] > 0:
                self.threat_level_var.set("POSTURE: CRITICAL")
                self.threat_level_lbl.configure(bg="#3B1219", fg=COLORS["critical"], highlightbackground=COLORS["critical"])
            elif sev_counts["HIGH"] > 0:
                self.threat_level_var.set("POSTURE: HIGH")
                self.threat_level_lbl.configure(bg="#3B1D12", fg=COLORS["high"], highlightbackground=COLORS["high"])
            elif sev_counts["MEDIUM"] > 0:
                self.threat_level_var.set("POSTURE: ELEVATED")
                self.threat_level_lbl.configure(bg="#362C12", fg=COLORS["medium"], highlightbackground=COLORS["medium"])
            else:
                self.threat_level_var.set("POSTURE: NORMAL")
                self.threat_level_lbl.configure(bg="#143828", fg=COLORS["normal"], highlightbackground=COLORS["normal"])

            # Only rebuild Treeview & evaluate Security Score when DB state changed
            if fast_db["version"] != self._last_rendered_db_ver:
                self._last_rendered_db_ver = fast_db["version"]
                dash.update_incident_stream(fast_db["recent_alerts"])
                with self.discovery_manager.lock:
                    disc_map = dict(self.discovery_manager.discovered)
                score_res = self.score_engine.evaluate(
                    alerts=fast_db["recent_alerts"],
                    discovered_devices=disc_map,
                    registered_devices=dev_cfg,
                    router_info=self.router_manager.router_info,
                    engine_stats=stats,
                )
                sc_val = score_res["score"]
                dash.kpi_vars["score"].set(f"{sc_val} / 100")
                dash.kpi_sub_vars["score"].set(f"{score_res['grade']} ({score_res['online_unknown']} Unk)")
                dash.score_explain_var.set(f"SCORE WHY: {score_res['delta_explanation']}")
                trend_pts = [str(h["score"]) for h in score_res.get("history", [])[-6:]]
                dash.score_trend_var.set(
                    f"{score_res['completeness'].split('(')[0].strip()}  |  TREND: [{' -> '.join(trend_pts) if trend_pts else str(sc_val)}]"
                )

            self.notif_btn_var.set(f"NOTIFICATIONS [{fast_db['unread_notifications']}]")

            svc_counts = stats.get("service_counts", {})
            if svc_counts:
                top_svcs = sorted(svc_counts.items(), key=lambda x: x[1], reverse=True)[:4]
                svc_text = " | ".join(f"{name}: {cnt}" for name, cnt in top_svcs)
                dash.global_svc_var.set(f"CLOUD DESTINATIONS: {svc_text}")
        except Exception:
            pass

        self.master.after(1000, self._schedule_ui_refresh)

    def on_closing(self):
        self.stop_nids()
        self.master.destroy()


def launch_gui():
    root = tk.Tk()
    app = HomeNIDSGUI(root)
    root.protocol("WM_DELETE_WINDOW", app.on_closing)
    root.mainloop()


if __name__ == "__main__":
    launch_gui()
