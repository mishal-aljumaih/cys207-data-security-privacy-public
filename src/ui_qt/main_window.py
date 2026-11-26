"""
Home-NIDS v3.2 - PySide6 (Qt 6) Commercial Desktop Window
=========================================================
Integrates the 4 Master-Detail Workspaces with instant startup (< 1.5s to first paint):
- Workspace A: Monitor (`MonitorWorkspace`) — rendered immediately on launch
- Workspace B: Investigate (`InvestigateWorkspace`) — lazy-initialized after show
- Workspace C: Network & Devices (`NetworkWorkspace`) — lazy-initialized after show
- Workspace D: System & Router (`SystemWorkspace`) — lazy-initialized after show

Heavy imports (`scapy`, `IPGeolocationService`, `ThreatIntelService`, non-visible
workspaces) and initial DB migration / SHA-256 audit chain / NIC enumeration are
deferred until after first paint via `QTimer.singleShot(0, ...)` and background
`QThread` workers.
"""

import os
import sys
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, QThread, QTimer, Signal, Slot
from PySide6.QtGui import QAction, QCloseEvent, QColor, QFont, QIcon, QPainter, QPen, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QPushButton,
    QStackedWidget,
    QStatusBar,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from src.core.notification_manager import NotificationManager

from .bridge import BackendBridge
from .theme import PALETTE, build_charcoal_stylesheet
from .workspaces.monitor_ws import MonitorWorkspace


def _build_app_icon() -> QIcon:
    """Create a valid non-null Home-NIDS shield QIcon (required by Windows Shell_NotifyIconW)."""
    pix = QPixmap(64, 64)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setBrush(QColor("#10B981"))
    painter.setPen(QPen(QColor("#064E3B"), 3))
    painter.drawRoundedRect(6, 6, 52, 52, 14, 14)
    painter.setPen(QPen(QColor("#FFFFFF"), 4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    painter.drawLine(20, 34, 28, 42)
    painter.drawLine(28, 42, 45, 22)
    painter.end()
    return QIcon(pix)


class HomeNIDSQtMainWindow(QMainWindow):
    """Root PySide6 Commercial Desktop Window for Home-NIDS v3.2."""

    _tray_toast_requested = Signal(str, str, str)

    WORKSPACES = [
        ("monitor", "Monitor"),
        ("investigate", "Investigate"),
        ("network", "Network && Devices"),
        ("system", "System && Router"),
    ]

    def __init__(self, bridge: Optional[BackendBridge] = None, auto_start_services: bool = True):
        super().__init__()
        # defer DB migration until after the first window paint so startup feels instant
        os.environ.setdefault("HOME_NIDS_DEFER_DB_MIGRATION", "1")
        self.setWindowTitle("Home-NIDS — Network Intrusion Detection & Traffic Analyzer")
        self._app_icon = _build_app_icon()
        self.setWindowIcon(self._app_icon)
        self.resize(1380, 860)
        self.setMinimumSize(1120, 700)
        self.setStyleSheet(build_charcoal_stylesheet())

        self.bridge = bridge or BackendBridge(self)
        self._auto_start_services = bool(auto_start_services)
        self._deferred_init_started = False
        self._closing = False

        # Persistent Windows/Desktop System Tray Icon for reliable native OS notifications
        self.tray_icon = QSystemTrayIcon(self._app_icon, self)
        self.tray_icon.setToolTip("Home-NIDS v3.2 — Network Intrusion Detection System")
        tray_menu = QMenu(self)
        act_show = QAction("Open Home-NIDS", self)
        act_show.triggered.connect(self._restore_from_tray)
        act_test = QAction("Test Windows Alert (OS Toast)", self)
        act_test.triggered.connect(self._trigger_tray_test_toast)
        act_quit = QAction("Exit", self)
        act_quit.triggered.connect(self.close)
        tray_menu.addAction(act_show)
        tray_menu.addAction(act_test)
        tray_menu.addSeparator()
        tray_menu.addAction(act_quit)
        self.tray_icon.setContextMenu(tray_menu)
        self.tray_icon.activated.connect(self._on_tray_activated)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray_icon.show()

        self._tray_toast_requested.connect(self._show_tray_toast_on_gui_thread, Qt.ConnectionType.QueuedConnection)
        NotificationManager.register_ui_toast_handler(self._dispatch_toast_via_tray)

        central = QWidget()
        self.setCentralWidget(central)
        main_vbox = QVBoxLayout(central)
        main_vbox.setContentsMargins(0, 0, 0, 0)
        main_vbox.setSpacing(0)

        # ------------------------------------------------------------------
        # 1. Top Application Header & Segmented Workspace Bar
        # ------------------------------------------------------------------
        top_bar = QFrame()
        top_bar.setObjectName("TopToolbar")
        top_bar.setFixedHeight(54)
        top_hbox = QHBoxLayout(top_bar)
        top_hbox.setContentsMargins(16, 0, 16, 0)
        top_hbox.setSpacing(12)

        brand_lbl = QLabel("Home-NIDS")
        brand_lbl.setStyleSheet(f"font-size: 15px; font-weight: 700; color: {PALETTE['text_primary']};")
        ver_lbl = QLabel("v3.2 Qt")
        ver_lbl.setStyleSheet(
            f"background-color: {PALETTE['accent_subtle']}; color: {PALETTE['accent']}; "
            f"border: 1px solid #1E4638; border-radius: 4px; padding: 2px 7px; font-size: 11px; font-weight: 600;"
        )
        top_hbox.addWidget(brand_lbl)
        top_hbox.addWidget(ver_lbl)
        top_hbox.addSpacing(18)

        # Center-Left: 4-Workspace Segmented Switcher
        switcher = QFrame()
        switcher.setObjectName("WorkspaceSwitcher")
        sw_hbox = QHBoxLayout(switcher)
        sw_hbox.setContentsMargins(3, 3, 3, 3)
        sw_hbox.setSpacing(2)

        self.nav_buttons: Dict[str, QPushButton] = {}
        for key, title in self.WORKSPACES:
            btn = QPushButton(title)
            btn.setProperty("class", "nav_tab")
            btn.setProperty("active", "false")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _checked=False, k=key: self.switch_workspace(k))
            sw_hbox.addWidget(btn)
            self.nav_buttons[key] = btn

        top_hbox.addWidget(switcher)
        top_hbox.addStretch(1)

        # Right: Engine State Indicator, Notifications Button & Capture Controls
        self.engine_state_lbl = QLabel("Standby")
        self._apply_engine_badge_style("standby")
        top_hbox.addWidget(self.engine_state_lbl)

        self.notif_btn = QPushButton("Notifications (0)")
        self.notif_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.notif_btn.clicked.connect(self._open_notifications_tab)
        top_hbox.addWidget(self.notif_btn)

        self.start_btn = QPushButton("Start Capture")
        self.start_btn.setProperty("class", "primary_btn")
        self.start_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.start_btn.clicked.connect(self.bridge.start_live_capture)
        top_hbox.addWidget(self.start_btn)

        self.sim_btn = QPushButton("Simulate")
        self.sim_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.sim_btn.clicked.connect(self.bridge.start_simulation)
        top_hbox.addWidget(self.sim_btn)

        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setProperty("class", "danger_btn")
        self.stop_btn.setEnabled(False)
        self.stop_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.stop_btn.clicked.connect(self.bridge.stop_capture)
        top_hbox.addWidget(self.stop_btn)

        main_vbox.addWidget(top_bar)

        # ------------------------------------------------------------------
        # 2. Stacked Workspace Container (Monitor immediate; others lazy)
        # ------------------------------------------------------------------
        self.stack = QStackedWidget()

        self.monitor_ws = MonitorWorkspace(
            self.bridge,
            on_open_investigate=self._navigate_to_investigate_alert,
        )
        self._investigate_ws: Optional[Any] = None
        self._network_ws: Optional[Any] = None
        self._system_ws: Optional[Any] = None

        self._placeholders: Dict[str, QWidget] = {
            "investigate": QWidget(),
            "network": QWidget(),
            "system": QWidget(),
        }
        self.workspace_widgets: Dict[str, QWidget] = {
            "monitor": self.monitor_ws,
            "investigate": self._placeholders["investigate"],
            "network": self._placeholders["network"],
            "system": self._placeholders["system"],
        }

        for key, _ in self.WORKSPACES:
            self.stack.addWidget(self.workspace_widgets[key])

        main_vbox.addWidget(self.stack, stretch=1)

        # ------------------------------------------------------------------
        # 3. Bottom Status Bar
        # ------------------------------------------------------------------
        status_bar = QStatusBar()
        status_bar.setSizeGripEnabled(True)
        self.setStatusBar(status_bar)

        self.status_db_lbl = QLabel("Storage: SQLite WAL Initializing...")
        self.status_gw_lbl = QLabel("Gateway: Probing...")
        self.status_rate_lbl = QLabel("Throughput: 0 pkt/s")
        for lbl in (self.status_db_lbl, self.status_gw_lbl, self.status_rate_lbl):
            lbl.setStyleSheet(
                f"color: {PALETTE['text_secondary']}; padding: 0 10px; font-family: Consolas, monospace;"
            )
            status_bar.addPermanentWidget(lbl)

        self.current_workspace = "monitor"
        self.switch_workspace("monitor")

        # ------------------------------------------------------------------
        # 4. Connect BackendBridge Signals -> Main Window Slots
        # ------------------------------------------------------------------
        self.bridge.engine_state_changed.connect(self._on_engine_state_changed)
        self.bridge.telemetry_updated.connect(self._on_telemetry_updated)
        self.bridge.packet_logs_batch.connect(self._on_packet_logs_batch)
        self.bridge.status_message.connect(self._on_status_message)
        self.bridge.router_updated.connect(self._on_router_updated)
        self.bridge.discovery_updated.connect(self._on_discovery_updated)

        if auto_start_services:
            QTimer.singleShot(0, self._deferred_post_show_init)

    def _deferred_post_show_init(self):
        """Run background workers after first window paint."""
        if self._deferred_init_started or self.bridge._shutting_down:
            return
        self._deferred_init_started = True
        self.bridge.start_background_services()

    def _ensure_workspace(self, key: str) -> QWidget:
        """Lazily import and construct non-visible workspaces on first access."""
        if key == "monitor":
            return self.monitor_ws

        if key == "investigate":
            if self._investigate_ws is None:
                from .workspaces.investigate_ws import InvestigateWorkspace
                ws = InvestigateWorkspace(
                    self.bridge,
                    on_inspect_host_in_network=self._navigate_to_network_host,
                )
                self._replace_placeholder("investigate", ws)
                self._investigate_ws = ws
            return self._investigate_ws

        if key == "network":
            if self._network_ws is None:
                from .workspaces.network_ws import NetworkWorkspace
                ws = NetworkWorkspace(self.bridge)
                self._replace_placeholder("network", ws)
                self._network_ws = ws
            return self._network_ws

        if key == "system":
            if self._system_ws is None:
                from .workspaces.system_ws import SystemWorkspace
                ws = SystemWorkspace(
                    self.bridge,
                    on_navigate_target=self._navigate_from_notification,
                )
                self._replace_placeholder("system", ws)
                self._system_ws = ws
            return self._system_ws

        return self.monitor_ws

    def _replace_placeholder(self, key: str, real_widget: QWidget):
        old = self.workspace_widgets.get(key)
        idx = self.stack.indexOf(old) if old is not None else -1
        if idx >= 0:
            was_current = (self.stack.currentWidget() is old)
            self.stack.removeWidget(old)
            self.stack.insertWidget(idx, real_widget)
            if was_current:
                self.stack.setCurrentWidget(real_widget)
            old.deleteLater()
        else:
            self.stack.addWidget(real_widget)
        self.workspace_widgets[key] = real_widget

    @property
    def investigate_ws(self):
        return self._ensure_workspace("investigate")

    @property
    def network_ws(self):
        return self._ensure_workspace("network")

    @property
    def system_ws(self):
        return self._ensure_workspace("system")

    def _open_notifications_tab(self):
        self.switch_workspace("system")
        self.system_ws.tabs.setCurrentIndex(1)
        self.system_ws.refresh_notifications()

    def _navigate_to_investigate_alert(self, alert: Optional[Dict[str, Any]] = None):
        self.switch_workspace("investigate")
        self.investigate_ws.focus_alert_or_query(alert=alert)

    def _navigate_to_network_host(self, ip: str):
        self.switch_workspace("network")
        self.network_ws.focus_device_by_ip(ip)

    def _navigate_from_notification(self, category: str, target_ip: str):
        cat = str(category or "").upper()
        if "DEVICE" in cat or "QUARANTINE" in cat:
            self.switch_workspace("network")
            if target_ip and target_ip != "-":
                self.network_ws.focus_device_by_ip(target_ip)
        elif "ROUTER" in cat:
            self.switch_workspace("system")
            self.system_ws.tabs.setCurrentIndex(0)
        else:
            self.switch_workspace("investigate")
            self.investigate_ws.focus_alert_or_query(query_str=target_ip if target_ip != "-" else "")

    def _apply_engine_badge_style(self, state_key: str):
        if state_key == "live":
            bg = PALETTE["accent_subtle"]
            fg = PALETTE["accent"]
            border = "#1E4638"
        elif state_key == "simulation":
            bg = "#132238"
            fg = PALETTE["simulated"]
            border = "#1D4ED8"
        else:
            bg = PALETTE["bg_main"]
            fg = PALETTE["text_secondary"]
            border = PALETTE["border"]

        self.engine_state_lbl.setStyleSheet(
            f"background-color: {bg}; color: {fg}; "
            f"border: 1px solid {border}; border-radius: 4px; padding: 4px 10px; "
            f"font-family: Consolas, monospace; font-size: 12px; font-weight: 600;"
        )

    @Slot(str, str)
    def _on_engine_state_changed(self, state_key: str, label: str):
        self.engine_state_lbl.setText(label)
        self._apply_engine_badge_style(state_key)
        running = state_key in ("live", "simulation")
        self.start_btn.setEnabled(not running)
        self.sim_btn.setEnabled(not running)
        self.stop_btn.setEnabled(running)

    @Slot(dict)
    def _on_telemetry_updated(self, payload: Dict[str, Any]):
        db_sum = payload.get("db_summary", {})
        unread = int(db_sum.get("unread_notifications", 0))
        self.notif_btn.setText(f"Notifications ({unread})")

        ver = db_sum.get("version", 0)
        poll_ms = payload.get("poll_ms", 0.0)
        self.status_db_lbl.setText(f"Storage: SQLite WAL (v{ver} | {poll_ms:.1f}ms)")

        router = payload.get("router_info") or {}
        gw_ip = router.get("gateway_ip")
        if gw_ip:
            prod = router.get("manufacturer", "Gateway")
            self.status_gw_lbl.setText(f"Gateway: {prod} ({gw_ip})")

        rate = payload.get("pkt_rate", 0)
        pkts = payload.get("packets_captured", 0)
        score = (payload.get("security_score") or {}).get("score", 100)
        self.status_rate_lbl.setText(f"Throughput: {rate} pkt/s | Pkts: {pkts:,} | Score: {score}/100")

        self.monitor_ws.update_telemetry(payload)
        if self._investigate_ws is not None:
            self._investigate_ws.update_telemetry(payload)
        if self._network_ws is not None:
            self._network_ws.update_telemetry(payload)
        if self._system_ws is not None:
            self._system_ws.update_telemetry(payload)

    @Slot(list)
    def _on_packet_logs_batch(self, lines: List[str]):
        self.monitor_ws.append_logs(lines)

    @Slot(str)
    def _on_status_message(self, msg: str):
        self.monitor_ws.append_logs([msg])

    @Slot(dict)
    def _on_router_updated(self, info: Dict[str, Any]):
        gw_ip = info.get("gateway_ip")
        if gw_ip:
            prod = info.get("manufacturer", "Gateway")
            self.status_gw_lbl.setText(f"Gateway: {prod} ({gw_ip})")
            self._on_status_message(f"[ROUTER] Detected gateway {gw_ip} — {info.get('model', prod)} ({info.get('status')})")

    @Slot(dict)
    def _on_discovery_updated(self, res: Dict[str, Any]):
        devs = res.get("devices", [])
        if devs:
            online_cnt = sum(1 for d in devs if d.get("online", False))
            self._on_status_message(f"[DISCOVERY] LAN ARP scan complete: {online_cnt} online / {len(devs)} total devices.")

    def switch_workspace(self, key: str):
        if key not in self.workspace_widgets:
            return
        widget = self._ensure_workspace(key)
        self.current_workspace = key
        self.stack.setCurrentWidget(widget)
        for k, btn in self.nav_buttons.items():
            btn.setProperty("active", "true" if k == key else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)

        if key == "investigate":
            self.investigate_ws.refresh_forensics()
        elif key == "network":
            self.network_ws.refresh_network_view()
        elif key == "system":
            self.system_ws.refresh_all()

    def _restore_from_tray(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason):
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self._restore_from_tray()

    def _trigger_tray_test_toast(self):
        self.switch_workspace("system")
        self.system_ws.tabs.setCurrentIndex(1)
        self.system_ws._send_test_toast()

    @Slot(str, str, str)
    def _show_tray_toast_on_gui_thread(self, title: str, body: str, severity: str):
        if self._closing or not QSystemTrayIcon.isSystemTrayAvailable():
            return
        if not self.tray_icon.isVisible():
            self.tray_icon.show()
        self.tray_icon.showMessage(
            title,
            body,
            QSystemTrayIcon.MessageIcon.Warning,
            5000,
        )

    def _dispatch_toast_via_tray(self, title: str, body: str, severity: str):
        """Thread-safe handler called by NotificationManager to display native OS toast via QSystemTrayIcon."""
        if self._closing:
            return False, "Window closing"
        if not QSystemTrayIcon.isSystemTrayAvailable() or not QSystemTrayIcon.supportsMessages():
            return False, "Qt system tray notifications unavailable"
        if self.tray_icon.icon().isNull():
            return False, "Tray QIcon is null"
        if QThread.currentThread() == self.thread():
            self._show_tray_toast_on_gui_thread(title, body, severity)
        else:
            self._tray_toast_requested.emit(title, body, severity)
        return True, "Delivered via Qt QSystemTrayIcon.showMessage (Windows Shell_NotifyIconW)"

    def closeEvent(self, event: QCloseEvent):
        self._closing = True
        NotificationManager.register_ui_toast_handler(None)
        if hasattr(self, "tray_icon") and self.tray_icon is not None:
            self.tray_icon.hide()
        self.bridge.shutdown()
        super().closeEvent(event)


def launch_qt_gui():
    os.environ.setdefault("HOME_NIDS_DEFER_DB_MIGRATION", "1")
    app = QApplication.instance() or QApplication(sys.argv)
    app.setFont(QFont("Segoe UI", 10))
    win = HomeNIDSQtMainWindow()
    win.show()
    sys.exit(app.exec())
