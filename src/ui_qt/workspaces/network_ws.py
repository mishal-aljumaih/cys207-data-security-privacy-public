"""
Home-NIDS v3.1 - Workspace C: NETWORK & DEVICES (Phase 1 Device Intelligence Upgrade)
=====================================================================================
Consolidates:
- Action & Filter Toolbar (Scan LAN Now, Probe Gateway, Trust Filter, Online Filter, Search).
- Master-Detail Horizontal Split:
  - Left Master (Vertical Split):
    1) Interactive Anti-Aliased Network Topology Canvas (`TopologyCanvasWidget`)
       showing central router/gateway and radial LAN endpoints.
    2) Tabbed Device Registry & Connection History:
       - Unified LAN Discovery & Asset Bandwidth Table with Explainable Per-Device Risk
         (`LOW`, `MODERATE`, `HIGH`, `CRITICAL`) and distinct `BLOCKED / UNTRUSTED / FAILED`
         quarantine status indicators.
       - Persistent Device Connection, IP-Change, MAC/IP Conflict & Quarantine History Log.
  - Right Detail Drawer (`Endpoint Inspector & Quarantine Controls`):
    - Full selected device profile, First/Last Seen timestamps, IP-change & MAC/IP conflict
      alerts, explainable per-device risk rationale, cumulative bandwidth metrics, trust
      assignment, Asset Registry editor, and honest Host Firewall vs Router Quarantine controls.
"""

from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFormLayout,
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

from src.core.network_discovery import NetworkDiscoveryManager, infer_device_type, lookup_vendor
from src.models.database import get_db
from src.models.devices import load_devices, save_devices
from src.models.storage import load_bandwidth_data

from ..bridge import BackendBridge
from ..theme import PALETTE
from ..widgets.topology_view import TopologyCanvasWidget


class NetworkWorkspace(QWidget):
    """Workspace C: Interactive Live Network Topology, LAN Discovery, Risk Scoring, and Quarantine."""

    def __init__(self, bridge: BackendBridge, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.bridge = bridge
        # track currently selected device in the topology/table for the right detail panel
        self._selected_mac: str = ""
        self._selected_ip: str = ""
        self._displayed_devices: List[Dict[str, Any]] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 12, 16, 12)
        root.setSpacing(10)

        # ------------------------------------------------------------------
        # 1. Top Discovery & Topology Toolbar
        # ------------------------------------------------------------------
        toolbar = QFrame()
        toolbar.setProperty("class", "surface_panel")
        tb_hbox = QHBoxLayout(toolbar)
        tb_hbox.setContentsMargins(12, 8, 12, 8)
        tb_hbox.setSpacing(10)

        scan_btn = QPushButton("Scan LAN Now")
        scan_btn.setProperty("class", "primary_btn")
        scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        scan_btn.clicked.connect(self.bridge.trigger_network_scan)
        tb_hbox.addWidget(scan_btn)

        gw_btn = QPushButton("Probe Gateway")
        gw_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        gw_btn.clicked.connect(self.bridge.trigger_router_probe)
        tb_hbox.addWidget(gw_btn)

        tb_hbox.addWidget(QLabel("Trust:"))
        self.trust_filter = QComboBox()
        self.trust_filter.addItems(["ALL", "TRUSTED", "NEW / UNKNOWN", "UNTRUSTED", "BLOCKED"])
        self.trust_filter.currentTextChanged.connect(lambda _: self.refresh_network_view())
        tb_hbox.addWidget(self.trust_filter)

        tb_hbox.addWidget(QLabel("State:"))
        self.state_filter = QComboBox()
        self.state_filter.addItems(["ALL DEVICES", "ONLINE ONLY"])
        self.state_filter.currentTextChanged.connect(lambda _: self.refresh_network_view())
        tb_hbox.addWidget(self.state_filter)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search IP, MAC, hostname, vendor...")
        self.search_box.textChanged.connect(lambda _: self.refresh_network_view())
        tb_hbox.addWidget(self.search_box, stretch=1)

        self.counts_lbl = QLabel("0 Online | 0 Trusted | 0 Unknown | 0 Untrusted")
        self.counts_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['text_secondary']}; font-family: Consolas, monospace;"
        )
        tb_hbox.addWidget(self.counts_lbl)

        root.addWidget(toolbar)

        # ------------------------------------------------------------------
        # 2. Master-Detail Horizontal Splitter
        # ------------------------------------------------------------------
        main_split = QSplitter(Qt.Orientation.Horizontal)

        left_split = QSplitter(Qt.Orientation.Vertical)

        topo_frame = QFrame()
        topo_frame.setProperty("class", "surface_panel")
        tf_vbox = QVBoxLayout(topo_frame)
        tf_vbox.setContentsMargins(12, 8, 12, 8)
        tf_vbox.setSpacing(4)

        tf_top = QHBoxLayout()
        tf_hdr = QLabel("Interactive Live Network Topology (Click any node to inspect risk or quarantine)")
        tf_hdr.setStyleSheet(f"font-size: 12px; font-weight: 600; color: {PALETTE['text_primary']};")
        tf_top.addWidget(tf_hdr)
        tf_top.addStretch(1)
        self.gw_summary_lbl = QLabel("Gateway: Probing...")
        self.gw_summary_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['text_secondary']}; font-family: Consolas, monospace;"
        )
        tf_top.addWidget(self.gw_summary_lbl)
        tf_vbox.addLayout(tf_top)

        self.topology_canvas = TopologyCanvasWidget()
        self.topology_canvas.node_selected.connect(self._on_topology_node_clicked)
        tf_vbox.addWidget(self.topology_canvas, stretch=1)

        # Bottom Tabs: (1) Discovered LAN & Registered Assets | (2) Connection, IP-Change & Quarantine History
        bottom_tabs = QTabWidget()

        dev_tab = QWidget()
        dt_vbox = QVBoxLayout(dev_tab)
        dt_vbox.setContentsMargins(6, 6, 6, 6)

        self.device_table = QTableWidget(0, 11)
        self.device_table.setHorizontalHeaderLabels(
            [
                "State",
                "Trust",
                "Quarantine",
                "Risk",
                "IP Address",
                "MAC Address",
                "Name / Hostname",
                "Vendor (OUI)",
                "Total MB",
                "First Seen",
                "Last Seen",
            ]
        )
        self.device_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.device_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.device_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.device_table.verticalHeader().setVisible(False)
        self.device_table.horizontalHeader().setMinimumSectionSize(50)
        self.device_table.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.device_table.setColumnWidth(0, 54)
        self.device_table.setColumnWidth(1, 76)
        self.device_table.setColumnWidth(2, 88)
        self.device_table.setColumnWidth(3, 78)
        self.device_table.setColumnWidth(4, 96)
        self.device_table.setColumnWidth(5, 112)
        self.device_table.setColumnWidth(7, 92)
        self.device_table.setColumnWidth(8, 60)
        self.device_table.setColumnWidth(9, 76)
        self.device_table.setColumnWidth(10, 76)
        self.device_table.itemSelectionChanged.connect(self._on_table_device_selected)
        dt_vbox.addWidget(self.device_table)
        bottom_tabs.addTab(dev_tab, "Discovered LAN && Asset Registry")

        hist_tab = QWidget()
        ht_vbox = QVBoxLayout(hist_tab)
        ht_vbox.setContentsMargins(6, 6, 6, 6)
        self.history_table = QTableWidget(0, 6)
        self.history_table.setHorizontalHeaderLabels(
            ["Timestamp", "Event", "IP Address", "MAC Address", "Vendor", "Details"]
        )
        self.history_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.history_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.history_table.verticalHeader().setVisible(False)
        self.history_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.history_table.setColumnWidth(0, 135)
        self.history_table.setColumnWidth(1, 118)
        self.history_table.setColumnWidth(2, 110)
        self.history_table.setColumnWidth(3, 128)
        self.history_table.setColumnWidth(4, 120)
        ht_vbox.addWidget(self.history_table)
        bottom_tabs.addTab(hist_tab, "Connection, IP-Change && Quarantine History")

        left_split.addWidget(topo_frame)
        left_split.addWidget(bottom_tabs)
        left_split.setStretchFactor(0, 50)
        left_split.setStretchFactor(1, 50)

        # ------------------------------------------------------------------
        # Right Detail Drawer: Endpoint Inspector, Risk Breakdown & Quarantine
        # ------------------------------------------------------------------
        right_drawer = QFrame()
        right_drawer.setProperty("class", "surface_panel")
        rd_vbox = QVBoxLayout(right_drawer)
        rd_vbox.setContentsMargins(14, 10, 14, 10)
        rd_vbox.setSpacing(8)

        rd_hdr = QLabel("Endpoint Inspector, Risk & Quarantine")
        rd_hdr.setStyleSheet(f"font-size: 13px; font-weight: 600; color: {PALETTE['text_primary']};")
        rd_vbox.addWidget(rd_hdr)

        self.inspector_text = QPlainTextEdit()
        self.inspector_text.setReadOnly(True)
        self.inspector_text.setMaximumHeight(235)
        self.inspector_text.setPlainText(
            "Select a node on the Live Network Topology canvas or a row in the Discovered Devices table "
            "to inspect endpoint identity, First/Last Seen timestamps, per-device risk factors, "
            "cumulative bandwidth usage, and quarantine isolation scope."
        )
        rd_vbox.addWidget(self.inspector_text)

        # Trust Status Actions
        trust_lbl = QLabel("1. Endpoint Trust Classification")
        trust_lbl.setStyleSheet(f"font-size: 12px; font-weight: 600; color: {PALETTE['text_primary']};")
        rd_vbox.addWidget(trust_lbl)

        trust_hbox = QHBoxLayout()
        self.btn_mark_trusted = QPushButton("Mark Trusted")
        self.btn_mark_trusted.setProperty("class", "primary_btn")
        self.btn_mark_trusted.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_mark_trusted.clicked.connect(lambda: self._handle_set_trust(True))
        trust_hbox.addWidget(self.btn_mark_trusted)

        self.btn_mark_untrusted = QPushButton("Mark Untrusted")
        self.btn_mark_untrusted.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_mark_untrusted.clicked.connect(lambda: self._handle_set_trust(False))
        trust_hbox.addWidget(self.btn_mark_untrusted)
        rd_vbox.addLayout(trust_hbox)

        # Verified Quarantine Actions
        quar_lbl = QLabel("2. Verified Quarantine (Router API or Local Host Firewall)")
        quar_lbl.setStyleSheet(f"font-size: 12px; font-weight: 600; color: {PALETTE['text_primary']};")
        rd_vbox.addWidget(quar_lbl)

        quar_hbox = QHBoxLayout()
        self.btn_quarantine = QPushButton("Quarantine Device")
        self.btn_quarantine.setProperty("class", "danger_btn")
        self.btn_quarantine.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_quarantine.clicked.connect(self._handle_quarantine)
        quar_hbox.addWidget(self.btn_quarantine)

        self.btn_unquarantine = QPushButton("Release Quarantine")
        self.btn_unquarantine.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_unquarantine.clicked.connect(self._handle_unquarantine)
        quar_hbox.addWidget(self.btn_unquarantine)
        rd_vbox.addLayout(quar_hbox)

        # Asset Registry Editor (config/devices.json)
        reg_lbl = QLabel("3. Asset Registry Profile (config/devices.json)")
        reg_lbl.setStyleSheet(f"font-size: 12px; font-weight: 600; color: {PALETTE['text_primary']};")
        rd_vbox.addWidget(reg_lbl)

        form = QFormLayout()
        form.setSpacing(6)
        self.edit_mac = QLineEdit()
        self.edit_mac.setPlaceholderText("aa:bb:cc:dd:ee:ff")
        self.edit_ip = QLineEdit()
        self.edit_ip.setPlaceholderText("192.168.100.x")
        self.edit_name = QLineEdit()
        self.edit_name.setPlaceholderText("Friendly device name...")
        self.edit_type = QComboBox()
        self.edit_type.addItems(
            [
                "Workstation / PC",
                "Mobile / Tablet",
                "IoT / Smart Device",
                "Console / Media",
                "Router / Gateway",
                "Virtual Machine",
                "Network Device",
            ]
        )
        form.addRow("MAC Address:", self.edit_mac)
        form.addRow("IPv4 Address:", self.edit_ip)
        form.addRow("Asset Name:", self.edit_name)
        form.addRow("Category:", self.edit_type)
        rd_vbox.addLayout(form)

        reg_btns = QHBoxLayout()
        save_reg_btn = QPushButton("Save to Registry")
        save_reg_btn.setProperty("class", "primary_btn")
        save_reg_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        save_reg_btn.clicked.connect(self._handle_save_registry)
        reg_btns.addWidget(save_reg_btn)

        del_reg_btn = QPushButton("Remove from Registry")
        del_reg_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        del_reg_btn.clicked.connect(self._handle_remove_registry)
        reg_btns.addWidget(del_reg_btn)
        rd_vbox.addLayout(reg_btns)

        self.action_feedback_lbl = QLabel("")
        self.action_feedback_lbl.setWordWrap(True)
        self.action_feedback_lbl.setStyleSheet(
            f"font-size: 11px; color: {PALETTE['accent']}; font-family: Consolas, monospace;"
        )
        rd_vbox.addWidget(self.action_feedback_lbl)
        rd_vbox.addStretch(1)

        main_split.addWidget(left_split)
        main_split.addWidget(right_drawer)
        main_split.setStretchFactor(0, 66)
        main_split.setStretchFactor(1, 34)
        root.addWidget(main_split, stretch=1)

        self.bridge.discovery_updated.connect(lambda _: self.refresh_network_view())
        self.bridge.router_updated.connect(lambda _: self.refresh_network_view())
        self.refresh_network_view()

    def focus_device_by_ip(self, ip: str):
        if not ip:
            return
        self.search_box.setText(ip)
        self.refresh_network_view()
        if self._displayed_devices:
            self.device_table.selectRow(0)

    @staticmethod
    def _format_short_ts(ts_raw: Any) -> str:
        s = str(ts_raw or "-").strip()
        if not s or s == "-" or s.startswith("Registered"):
            return s
        s = s[:19].replace("T", " ")
        return s[5:] if len(s) == 19 else s

    @staticmethod
    def _derive_quarantine_badge(dev: Dict[str, Any]) -> str:
        q_stat = str(dev.get("quarantine_status", "")).upper()
        iso = str(dev.get("isolation_mechanism", "NONE")).upper()
        trust = str(dev.get("trust_status", "")).upper()
        if "ROUTER" in q_stat or "ROUTER_API_VERIFIED" in iso:
            return "BLOCKED (ROUTER)"
        if "LOCAL FW" in q_stat or "FIREWALL" in iso:
            return "BLOCKED (LOCAL FW)"
        if "FAILED" in q_stat or "FAILED" in iso or "NOT BLOCKED" in iso:
            return "FAILED (UNTRUSTED)"
        if trust == "BLOCKED":
            return "BLOCKED"
        return "NONE"

    def _build_unified_device_list(self) -> List[Dict[str, Any]]:
        disc_map = {
            k.lower(): dict(v)
            for k, v in list(self.bridge.discovery_manager.discovered.items())
        }
        reg_map = load_devices()
        bw_map = load_bandwidth_data()
        gw_ip = self.bridge.router_manager.router_info.get("gateway_ip", "")
        recent_alerts = get_db().get_dashboard_fast_summary().get("recent_alerts", [])

        unified: Dict[str, Dict[str, Any]] = {}

        # 1. Start with discovered LAN endpoints
        for mac, rec in disc_map.items():
            entry = dict(rec)
            entry["mac"] = mac
            entry["is_gateway"] = bool(gw_ip and entry.get("ip") == gw_ip)
            bw = bw_map.get(mac, {})
            entry["upload_mb"] = float(bw.get("upload_mb", 0.0))
            entry["download_mb"] = float(bw.get("download_mb", 0.0))
            entry["local_mb"] = float(bw.get("local_mb", 0.0))
            entry["total_mb"] = float(bw.get("total_mb", 0.0))
            entry["packets"] = int(bw.get("packets", 0))
            if bw.get("first_seen") and (not entry.get("first_seen") or entry.get("first_seen") == "-"):
                entry["first_seen"] = bw["first_seen"]
            entry["risk_info"] = NetworkDiscoveryManager.calculate_device_risk(entry, recent_alerts)
            unified[mac] = entry

        # 2. Merge registered assets from config/devices.json that aren't in ARP cache yet
        for mac_raw, cfg in reg_map.items():
            mac = mac_raw.lower()
            bw = bw_map.get(mac, {})
            if mac in unified:
                unified[mac]["is_known"] = True
                unified[mac]["known_name"] = cfg.get("name", unified[mac].get("known_name", ""))
                if cfg.get("type"):
                    unified[mac]["device_type"] = cfg["type"]
                unified[mac]["risk_info"] = NetworkDiscoveryManager.calculate_device_risk(unified[mac], recent_alerts)
            else:
                ip = cfg.get("ip", "")
                vendor = lookup_vendor(mac)
                entry = {
                    "mac": mac,
                    "ip": ip,
                    "previous_ip": "",
                    "ip_conflict_with": "",
                    "hostname": cfg.get("name", "-"),
                    "known_name": cfg.get("name", ""),
                    "vendor": vendor,
                    "device_type": cfg.get("type") or infer_device_type(vendor, cfg.get("name", "")),
                    "is_known": True,
                    "is_gateway": bool(gw_ip and ip == gw_ip),
                    "trust_status": "TRUSTED" if cfg.get("enabled", True) else "UNTRUSTED",
                    "isolation_mechanism": "NONE",
                    "quarantine_status": "NONE",
                    "online": False,
                    "first_seen": bw.get("first_seen", "-"),
                    "last_seen": bw.get("last_seen", "Offline"),
                    "upload_mb": float(bw.get("upload_mb", 0.0)),
                    "download_mb": float(bw.get("download_mb", 0.0)),
                    "local_mb": float(bw.get("local_mb", 0.0)),
                    "total_mb": float(bw.get("total_mb", 0.0)),
                    "packets": int(bw.get("packets", 0)),
                }
                entry["risk_info"] = NetworkDiscoveryManager.calculate_device_risk(entry, recent_alerts)
                unified[mac] = entry

        all_items = list(unified.values())
        all_items.sort(
            key=lambda d: (
                not d.get("online", False),
                -int(d.get("risk_info", {}).get("risk_score", 0)),
                str(d.get("ip", "")),
            )
        )
        return all_items

    def refresh_network_view(self):
        all_devs = self._build_unified_device_list()
        router_info = dict(self.bridge.router_manager.router_info)

        gw_ip = router_info.get("gateway_ip") or "Pending"
        gw_model = router_info.get("model") or "Probing..."
        self.gw_summary_lbl.setText(f"Gateway: {gw_ip} ({gw_model})")

        on_cnt = sum(1 for d in all_devs if d.get("online"))
        tr_cnt = sum(1 for d in all_devs if d.get("trust_status") == "TRUSTED")
        unk_cnt = sum(1 for d in all_devs if d.get("trust_status") == "NEW / UNKNOWN")
        unt_cnt = sum(1 for d in all_devs if d.get("trust_status") in ("UNTRUSTED", "BLOCKED"))
        self.counts_lbl.setText(
            f"{on_cnt} Online | {tr_cnt} Trusted | {unk_cnt} Unknown | {unt_cnt} Untrusted/Blocked"
        )

        self.topology_canvas.set_topology_data(router_info, all_devs)

        tf = self.trust_filter.currentText().upper()
        sf = self.state_filter.currentText().upper()
        q = self.search_box.text().strip().lower()

        filtered: List[Dict[str, Any]] = []
        for d in all_devs:
            if sf == "ONLINE ONLY" and not d.get("online"):
                continue
            if tf != "ALL" and str(d.get("trust_status", "")).upper() != tf:
                continue
            if q:
                blob = " ".join(
                    str(d.get(k, "")) for k in ("ip", "mac", "hostname", "known_name", "vendor", "device_type")
                ).lower()
                if q not in blob:
                    continue
            filtered.append(d)

        self._displayed_devices = filtered
        self.device_table.setRowCount(len(filtered))

        for r_idx, d in enumerate(filtered):
            online = bool(d.get("online"))
            trust = str(d.get("trust_status", "NEW / UNKNOWN")).upper()
            q_badge = self._derive_quarantine_badge(d)
            risk_info = d.get("risk_info") or {"risk_level": "LOW", "risk_score": 0, "summary": "LOW (0)"}
            r_lvl = risk_info["risk_level"]
            name = d.get("known_name") or d.get("hostname") or "-"

            vals = [
                "ONLINE" if online else "OFFLINE",
                trust,
                q_badge,
                risk_info["summary"],
                str(d.get("ip", "")),
                str(d.get("mac", "")),
                str(name),
                str(d.get("vendor", "Unknown")),
                f"{float(d.get('total_mb', 0.0)):.2f}",
                self._format_short_ts(d.get("first_seen", "-")),
                self._format_short_ts(d.get("last_seen", "-")),
            ]
            for c_idx, val in enumerate(vals):
                it = QTableWidgetItem(val)
                if c_idx in (0, 1, 2, 3, 8):
                    it.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if c_idx == 0:
                    it.setForeground(QColor(PALETTE["accent"] if online else PALETTE["text_muted"]))
                elif c_idx == 1:
                    if trust == "TRUSTED":
                        it.setForeground(QColor(PALETTE["accent"]))
                    elif trust in ("UNTRUSTED", "BLOCKED"):
                        it.setForeground(QColor(PALETTE["critical"]))
                    else:
                        it.setForeground(QColor(PALETTE["medium"]))
                elif c_idx == 2:
                    if "BLOCKED" in q_badge:
                        it.setForeground(QColor(PALETTE["critical"]))
                    elif "FAILED" in q_badge:
                        it.setForeground(QColor(PALETTE["high"]))
                    else:
                        it.setForeground(QColor(PALETTE["text_muted"]))
                elif c_idx == 3:
                    if r_lvl == "CRITICAL":
                        it.setForeground(QColor(PALETTE["critical"]))
                    elif r_lvl == "HIGH":
                        it.setForeground(QColor(PALETTE["high"]))
                    elif r_lvl == "MODERATE":
                        it.setForeground(QColor(PALETTE["medium"]))
                    else:
                        it.setForeground(QColor(PALETTE["accent"]))
                self.device_table.setItem(r_idx, c_idx, it)

        # Populate Connection, IP-Change & Quarantine History
        hist_rows = get_db().query_device_history(limit=120)
        self.history_table.setRowCount(len(hist_rows))
        for r_idx, h in enumerate(hist_rows):
            ev = str(h.get("event", ""))
            vals = [
                str(h.get("timestamp", ""))[:19].replace("T", " "),
                ev,
                str(h.get("ip", "")),
                str(h.get("mac", "")),
                str(h.get("vendor", "")),
                str(h.get("details", "")),
            ]
            for c_idx, val in enumerate(vals):
                it = QTableWidgetItem(val)
                if c_idx == 1:
                    it.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    if "CONFLICT" in ev or "QUARANTINE" in ev:
                        it.setForeground(QColor(PALETTE["critical"]))
                    elif "IP_CHANGED" in ev or "NEW_DEVICE" in ev:
                        it.setForeground(QColor(PALETTE["medium"]))
                    elif "CONNECTED" in ev:
                        it.setForeground(QColor(PALETTE["accent"]))
                self.history_table.setItem(r_idx, c_idx, it)

        if self._displayed_devices and not self._selected_mac:
            self.device_table.selectRow(0)

    def _on_table_device_selected(self):
        row = self.device_table.currentRow()
        if 0 <= row < len(self._displayed_devices):
            dev = self._displayed_devices[row]
            self.topology_canvas.select_identifier(dev.get("mac") or dev.get("ip", ""))
            self._populate_inspector(dev)

    def _on_topology_node_clicked(self, node: Dict[str, Any]):
        self._populate_inspector(node)
        mac = node.get("mac", "")
        for idx, d in enumerate(self._displayed_devices):
            if d.get("mac") == mac or (node.get("ip") and d.get("ip") == node.get("ip")):
                self.device_table.selectRow(idx)
                break

    def _populate_inspector(self, dev: Dict[str, Any]):
        mac = str(dev.get("mac", "")).lower()
        ip = str(dev.get("ip", ""))
        self._selected_mac = mac if mac and mac != "gateway" else ""
        self._selected_ip = ip

        name = dev.get("known_name") or dev.get("hostname") or "-"
        q_badge = self._derive_quarantine_badge(dev)
        iso = dev.get("isolation_mechanism") or "NONE"
        is_gw = bool(dev.get("is_gateway"))

        if is_gw and dev.get("router_info"):
            ri = dev["router_info"]
            text = (
                f"ROLE              : DEFAULT GATEWAY / ROUTER\n"
                f"Gateway IP        : {ri.get('gateway_ip', ip)}\n"
                f"MAC Address       : {ri.get('mac', mac)}\n"
                f"Manufacturer      : {ri.get('manufacturer', 'Unknown')}\n"
                f"Detected Model    : {ri.get('model', 'Unknown')}\n"
                f"Reachability      : {ri.get('status', '-')}\n"
                f"HTTP Admin Port   : {ri.get('http_admin_port') or 'Closed'}\n"
                f"Safety Policy     : {ri.get('api_reason', '-')}"
            )
        else:
            risk_info = dev.get("risk_info") or NetworkDiscoveryManager.calculate_device_risk(dev, [])
            risk_reasons = "; ".join(risk_info.get("reasons", []))
            prev_ip_note = f" (Previous IP: {dev['previous_ip']})" if dev.get("previous_ip") else ""
            conflict_note = f"\nMAC/IP Conflict   : CONFLICT WITH {dev['ip_conflict_with']}" if dev.get("ip_conflict_with") else ""

            text = (
                f"Asset Name / Host : {name} (Hostname: {dev.get('hostname', '-')})\n"
                f"IPv4 Address      : {ip}{prev_ip_note}\n"
                f"MAC Address       : {mac}{conflict_note}\n"
                f"OUI Manufacturer  : {dev.get('vendor', 'Unknown')} ({dev.get('device_type', 'Network Device')})\n"
                f"Connection State  : {'ONLINE (Active in ARP)' if dev.get('online') else 'OFFLINE'}\n"
                f"First / Last Seen : {str(dev.get('first_seen', '-'))[:19].replace('T', ' ')}  |  "
                f"{str(dev.get('last_seen', '-'))[:19].replace('T', ' ')}\n"
                f"Trust & Quarantine: Trust={dev.get('trust_status', 'NEW / UNKNOWN')}  |  "
                f"Quarantine={q_badge} ({iso})\n"
                f"Device Risk Score : {risk_info['risk_level']} ({risk_info['risk_score']}/100) — {risk_reasons}\n"
                f"Cumulative Traffic: Total={float(dev.get('total_mb', 0.0)):.2f} MB "
                f"(Up={float(dev.get('upload_mb', 0.0)):.2f} MB, Down={float(dev.get('download_mb', 0.0)):.2f} MB, "
                f"Pkts={int(dev.get('packets', 0)):,})"
            )
        self.inspector_text.setPlainText(text)

        if self._selected_mac:
            self.edit_mac.setText(self._selected_mac)
            self.edit_ip.setText(ip)
            self.edit_name.setText(name if name != "-" else f"Device-{self._selected_mac[-5:]}")
            cat = str(dev.get("device_type", "Network Device"))
            idx = self.edit_type.findText(cat)
            if idx >= 0:
                self.edit_type.setCurrentIndex(idx)

    def _ensure_mac_in_discovery(self, mac: str) -> str:
        norm = mac.strip().lower()
        if not norm:
            return ""
        now_iso = get_db()._connect().execute("SELECT datetime('now', 'localtime')").fetchone()[0]
        with self.bridge.discovery_manager.lock:
            if norm not in self.bridge.discovery_manager.discovered:
                self.bridge.discovery_manager.discovered[norm] = {
                    "mac": norm,
                    "ip": self.edit_ip.text().strip(),
                    "previous_ip": "",
                    "ip_conflict_with": "",
                    "hostname": self.edit_name.text().strip() or "-",
                    "vendor": lookup_vendor(norm),
                    "device_type": self.edit_type.currentText(),
                    "known_name": self.edit_name.text().strip(),
                    "is_known": True,
                    "is_gateway": False,
                    "trust_status": "NEW / UNKNOWN",
                    "isolation_mechanism": "NONE",
                    "quarantine_status": "NONE",
                    "online": False,
                    "first_seen": now_iso,
                    "last_seen": now_iso,
                }
        return norm

    def _handle_set_trust(self, trusted: bool):
        mac = self._ensure_mac_in_discovery(self._selected_mac or self.edit_mac.text())
        if not mac:
            self.action_feedback_lbl.setText("Select a device first.")
            return
        res = self.bridge.discovery_manager.set_trust_status(mac, trusted=trusted)
        self.action_feedback_lbl.setText(
            f"Updated {mac} trust status -> {res.get('status', 'ERROR')}"
        )
        self.refresh_network_view()

    def _handle_quarantine(self, confirmed: bool = False):
        mac = self._ensure_mac_in_discovery(self._selected_mac or self.edit_mac.text())
        if not mac:
            self.action_feedback_lbl.setText("Select a device to quarantine.")
            return
        if not confirmed:
            ans = QMessageBox.question(
                self,
                "Confirm Verified Endpoint Quarantine",
                f"Quarantine endpoint {mac} ({self._selected_ip})?\n\n"
                "Home-NIDS will attempt:\n"
                "1) Verified Router API block (network-wide) if supported, or\n"
                "2) Verified local Windows Firewall block (isolates this NIDS host PC only).\n"
                "If neither can be verified without elevation, the status will be reported as FAILED (Marked UNTRUSTED Only).",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
        res = self.bridge.discovery_manager.quarantine_device(
            mac, router_manager=self.bridge.router_manager, confirmed=True
        )
        self.action_feedback_lbl.setText(f"[{res.get('isolation_state')}] {res.get('message')}")
        self.refresh_network_view()

    def _handle_unquarantine(self, confirmed: bool = False):
        mac = self._ensure_mac_in_discovery(self._selected_mac or self.edit_mac.text())
        if not mac:
            self.action_feedback_lbl.setText("Select a device to release from quarantine.")
            return
        if not confirmed:
            ans = QMessageBox.question(
                self,
                "Confirm Quarantine Release",
                f"Release quarantine for {mac} ({self._selected_ip}) and restore to TRUSTED status?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
        res = self.bridge.discovery_manager.unquarantine_device(mac, restore_trusted=True, confirmed=True)
        self.action_feedback_lbl.setText(res.get("message", "Quarantine released."))
        self.refresh_network_view()

    def _handle_save_registry(self):
        mac = self.edit_mac.text().strip().lower().replace("-", ":")
        ip = self.edit_ip.text().strip()
        name = self.edit_name.text().strip()
        dtype = self.edit_type.currentText()
        if len(mac) != 17 or not name:
            self.action_feedback_lbl.setText("Valid 17-char MAC (aa:bb:cc:dd:ee:ff) and Asset Name required.")
            return
        cfg = load_devices()
        cfg[mac] = {
            "name": name,
            "ip": ip,
            "type": dtype,
            "enabled": True,
        }
        save_devices(cfg)
        self._ensure_mac_in_discovery(mac)
        self.bridge.discovery_manager.set_trust_status(mac, trusted=True)
        get_db().insert_audit_log("ASSET_REGISTRY", f"{mac} ({ip})", "SUCCESS", f"Saved asset '{name}' ({dtype})")
        self.action_feedback_lbl.setText(f"Saved '{name}' ({mac}) to config/devices.json.")
        self.refresh_network_view()

    def _handle_remove_registry(self):
        mac = (self.edit_mac.text().strip() or self._selected_mac).lower()
        cfg = load_devices()
        if mac not in cfg:
            self.action_feedback_lbl.setText(f"{mac} is not in config/devices.json.")
            return
        del cfg[mac]
        save_devices(cfg)
        get_db().insert_audit_log("ASSET_REGISTRY", mac, "SUCCESS", "Removed device from config/devices.json")
        self.action_feedback_lbl.setText(f"Removed {mac} from Asset Registry.")
        self.refresh_network_view()

    def update_telemetry(self, _payload: Dict[str, Any]):
        pass
