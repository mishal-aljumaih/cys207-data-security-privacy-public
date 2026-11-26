"""
Home-NIDS v3.0 - Interactive Anti-Aliased Network Topology View (Stage C)
=========================================================================
Visualizes the detected home network using actual data from
NetworkDiscoveryManager and RouterManager:
- Shows the router/gateway (e.g., default gateway at 192.168.1.1) as the central node.
- Displays discovered LAN devices radially around the gateway.
- Visually distinguishes Router, Trusted, New/Unknown, Untrusted/Blocked, and Offline nodes.
- Represents unconfirmed physical switch paths honestly as dashed inferred L3/ARP links.
- Supports click selection to inspect any endpoint or gateway in the right detail drawer.
"""

import math
from typing import Any, Dict, List, Optional, Tuple

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QMouseEvent, QPainter, QPen
from PySide6.QtWidgets import QWidget

from ..theme import PALETTE


class TopologyCanvasWidget(QWidget):
    """Interactive QPainter radial network topology canvas."""

    node_selected = Signal(dict)

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setMinimumHeight(290)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._gateway: Dict[str, Any] = {}
        self._devices: List[Dict[str, Any]] = []
        self._node_positions: List[Tuple[QPointF, float, Dict[str, Any]]] = []
        self._selected_mac_or_ip: Optional[str] = None

    def set_topology_data(self, gateway_info: Dict[str, Any], devices: List[Dict[str, Any]]):
        self._gateway = dict(gateway_info or {})
        self._devices = list(devices or [])
        self.update()

    def select_identifier(self, mac_or_ip: str):
        self._selected_mac_or_ip = mac_or_ip
        self.update()

    def mousePressEvent(self, event: QMouseEvent):
        # check if the user clicked inside any node circle on the radial map
        pos = event.position()
        for pt, radius, payload in self._node_positions:
            dist = math.hypot(pt.x() - pos.x(), pt.y() - pos.y())
            if dist <= (radius + 6.0):
                self._selected_mac_or_ip = payload.get("mac") or payload.get("ip")
                self.node_selected.emit(payload)
                self.update()
                return

    @staticmethod
    def _node_color(dev: Dict[str, Any]) -> QColor:
        if dev.get("is_gateway"):
            return QColor("#3B82F6")
        if not dev.get("online", False):
            return QColor("#4B5563")
        trust = str(dev.get("trust_status", "NEW / UNKNOWN")).upper()
        iso = str(dev.get("isolation_mechanism", "")).upper()
        if trust in ("UNTRUSTED", "BLOCKED") or "VERIFIED" in iso:
            return QColor(PALETTE["critical"])
        if trust == "TRUSTED":
            return QColor(PALETTE["accent"])
        return QColor(PALETTE["medium"])

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w = float(self.width())
        h = float(self.height())
        p.fillRect(QRectF(0, 0, w, h), QColor(PALETTE["bg_main"]))

        cx = w / 2.0
        cy = (h - 24.0) / 2.0
        center_pt = QPointF(cx, cy)

        # Subtle concentric radar range ring
        orbit_rx = min(w * 0.36, 260.0)
        orbit_ry = min((h - 40.0) * 0.36, 115.0)
        p.setPen(QPen(QColor("#1D2027"), 1.0, Qt.PenStyle.DotLine))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawEllipse(center_pt, orbit_rx, orbit_ry)

        self._node_positions.clear()

        gw_ip = self._gateway.get("gateway_ip") or "192.168.1.1"
        gw_mac = self._gateway.get("mac") or "gateway"
        gw_name = self._gateway.get("manufacturer") or "Default Gateway"

        gw_node = {
            "is_gateway": True,
            "ip": gw_ip,
            "mac": gw_mac,
            "hostname": gw_name,
            "vendor": self._gateway.get("manufacturer", "Gateway"),
            "device_type": "Router / Gateway",
            "trust_status": "GATEWAY",
            "online": bool(self._gateway.get("gateway_ip")),
            "router_info": self._gateway,
        }

        # Filter out the gateway from peripheral spokes so it isn't drawn twice
        spokes = [
            d for d in self._devices
            if d.get("ip") != gw_ip and not d.get("is_gateway", False)
        ]

        # 1. Draw spokes (dashed = inferred L3/ARP connection path)
        n = len(spokes)
        spoke_coords: List[Tuple[QPointF, Dict[str, Any]]] = []
        for idx, dev in enumerate(spokes):
            angle = (2.0 * math.pi * idx / max(1, n)) - (math.pi / 2.0)
            nx = cx + orbit_rx * math.cos(angle)
            ny = cy + orbit_ry * math.sin(angle)
            npt = QPointF(nx, ny)
            spoke_coords.append((npt, dev))

            is_online = bool(dev.get("online", False))
            line_col = QColor("#2E3440") if is_online else QColor("#1F2229")
            # Dashed line honestly indicates inferred ARP/L3 path rather than confirmed switch port
            pen = QPen(line_col, 1.3, Qt.PenStyle.DashLine)
            p.setPen(pen)
            p.drawLine(center_pt, npt)

        # 2. Draw Central Gateway Node
        gw_sel = self._selected_mac_or_ip in (gw_mac, gw_ip)
        if gw_sel:
            p.setPen(QPen(QColor("#FFFFFF"), 1.8))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawEllipse(center_pt, 25.0, 25.0)

        p.setPen(QPen(QColor("#1D4ED8"), 2.0))
        p.setBrush(QBrush(QColor("#1E3A8A")))
        p.drawEllipse(center_pt, 19.0, 19.0)

        p.setFont(QFont("Segoe UI", 8, QFont.Weight.Bold))
        p.setPen(QPen(QColor(PALETTE["text_primary"])))
        p.drawText(
            QRectF(cx - 80, cy + 21, 160, 15),
            Qt.AlignmentFlag.AlignCenter,
            f"{gw_name} ({gw_ip})",
        )
        self._node_positions.append((center_pt, 20.0, gw_node))

        # 3. Draw Discovered LAN Endpoint Nodes
        p.setFont(QFont("Consolas", 8))
        for npt, dev in spoke_coords:
            col = self._node_color(dev)
            ident = dev.get("mac") or dev.get("ip")
            is_sel = (self._selected_mac_or_ip is not None and ident == self._selected_mac_or_ip)

            if is_sel:
                p.setPen(QPen(QColor("#FFFFFF"), 1.6))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawEllipse(npt, 17.5, 17.5)

            p.setPen(QPen(QColor("#121316"), 1.5))
            p.setBrush(QBrush(col))
            p.drawEllipse(npt, 12.0, 12.0)

            label_name = dev.get("known_name") or dev.get("hostname") or dev.get("vendor") or "Device"
            if label_name == "-":
                label_name = dev.get("vendor", "Endpoint")
            label_ip = dev.get("ip", "")

            p.setPen(QPen(QColor(PALETTE["text_primary"] if dev.get("online") else PALETTE["text_muted"])))
            p.drawText(
                QRectF(npt.x() - 75, npt.y() + 14, 150, 14),
                Qt.AlignmentFlag.AlignCenter,
                f"{label_name[:16]}",
            )
            p.setPen(QPen(QColor(PALETTE["text_secondary"])))
            p.drawText(
                QRectF(npt.x() - 75, npt.y() + 26, 150, 14),
                Qt.AlignmentFlag.AlignCenter,
                f"{label_ip}",
            )
            self._node_positions.append((npt, 13.0, dev))

        # 4. Bottom Legend Bar
        legend_y = h - 20.0
        p.setFont(QFont("Consolas", 8))
        p.setPen(QPen(QColor(PALETTE["text_muted"])))
        p.drawText(
            QRectF(12, legend_y, w - 24, 16),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            "Blue = Gateway  |  Emerald = Trusted  |  Amber = Unknown  |  Red = Untrusted/Quarantined  |  Gray = Offline  |  Dashed Line = Inferred LAN Hop (ARP)",
        )
        p.end()
