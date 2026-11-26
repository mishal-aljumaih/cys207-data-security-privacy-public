"""
Home-NIDS v3.0 - Anti-Aliased QPainter Telemetry & Timeline Charts (Stage C)
============================================================================
Implements GlassWire / Little Snitch / Linear-inspired anti-aliased charts:
1. ThroughputChartWidget: Real-time 30s packet throughput area/line chart.
2. ProtocolDistributionWidget: Horizontal protocol & alert telemetry breakdown.
3. AttackTimelineWidget: Interactive multi-lane chronological attack timeline
   with strict visual separation between real threats (solid circles) and
   simulated events (hollow diamonds on dedicated SIMULATED lane).
"""

from typing import Any, Dict, List, Optional, Tuple

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QLinearGradient,
    QMouseEvent,
    QPainter,
    QPainterPath,
    QPen,
    QPolygonF,
)
from PySide6.QtWidgets import QWidget

from ..theme import PALETTE


class ThroughputChartWidget(QWidget):
    """Anti-aliased real-time packet throughput area chart (30-second sliding window)."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setMinimumHeight(150)
        self._values: List[int] = [0] * 30

    def set_values(self, values: List[int]):
        # keep only the latest 30 seconds so the chart slides smoothly
        self._values = list(values[-30:]) if values else [0] * 30
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w = float(self.width())
        h = float(self.height())
        p.fillRect(QRectF(0, 0, w, h), QColor(PALETTE["bg_main"]))

        pad_l, pad_r, pad_t, pad_b = 42.0, 14.0, 24.0, 22.0
        plot_w = max(10.0, w - pad_l - pad_r)
        plot_h = max(10.0, h - pad_t - pad_b)

        max_val = max(max(self._values) if self._values else 1, 10)
        mono_font = QFont("Consolas", 8)
        p.setFont(mono_font)

        # Horizontal reference grid lines
        grid_pen = QPen(QColor("#1F2229"), 1.0, Qt.PenStyle.DashLine)
        text_pen = QPen(QColor(PALETTE["text_muted"]))

        for i in range(4):
            ratio = i / 3.0
            y = pad_t + plot_h * ratio
            val_lbl = int(round(max_val * (1.0 - ratio)))
            p.setPen(grid_pen)
            p.drawLine(QPointF(pad_l, y), QPointF(w - pad_r, y))
            p.setPen(text_pen)
            p.drawText(
                QRectF(2, y - 8, pad_l - 6, 16),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                str(val_lbl),
            )

        # X-axis baseline labels
        p.setPen(text_pen)
        p.drawText(QRectF(pad_l, h - 18, 60, 16), Qt.AlignmentFlag.AlignLeft, "-30s")
        p.drawText(QRectF(pad_l + plot_w / 2 - 20, h - 18, 40, 16), Qt.AlignmentFlag.AlignCenter, "-15s")
        p.drawText(QRectF(w - pad_r - 40, h - 18, 40, 16), Qt.AlignmentFlag.AlignRight, "Now")

        # Top right live & peak summary
        live_val = self._values[-1] if self._values else 0
        peak_val = max(self._values) if self._values else 0
        p.setPen(QPen(QColor(PALETTE["accent"])))
        p.drawText(
            QRectF(pad_l, 4, plot_w, 16),
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
            f"Live: {live_val} pkt/s   Peak: {peak_val} pkt/s",
        )

        if len(self._values) < 2:
            p.end()
            return

        step_x = plot_w / float(len(self._values) - 1)
        pts: List[QPointF] = []
        for idx, v in enumerate(self._values):
            x = pad_l + idx * step_x
            norm = min(1.0, max(0.0, float(v) / float(max_val)))
            y = (pad_t + plot_h) - norm * plot_h
            pts.append(QPointF(x, y))

        # Smooth area fill path
        area_path = QPainterPath()
        area_path.moveTo(pad_l, pad_t + plot_h)
        for pt in pts:
            area_path.lineTo(pt)
        area_path.lineTo(pts[-1].x(), pad_t + plot_h)
        area_path.closeSubpath()

        grad = QLinearGradient(0, pad_t, 0, pad_t + plot_h)
        grad.setColorAt(0.0, QColor(16, 185, 129, 55))
        grad.setColorAt(1.0, QColor(16, 185, 129, 4))
        p.fillPath(area_path, QBrush(grad))

        # Crisp top stroke
        line_path = QPainterPath()
        line_path.moveTo(pts[0])
        for pt in pts[1:]:
            line_path.lineTo(pt)
        p.setPen(QPen(QColor(PALETTE["accent"]), 1.8))
        p.drawPath(line_path)

        # Current head indicator dot
        last_pt = pts[-1]
        p.setPen(QPen(QColor("#FFFFFF"), 1.2))
        p.setBrush(QBrush(QColor(PALETTE["accent"])))
        p.drawEllipse(last_pt, 3.2, 3.2)
        p.end()


class ProtocolDistributionWidget(QWidget):
    """Anti-aliased horizontal bar chart for protocol & alert distribution."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setMinimumHeight(150)
        self._counts: Dict[str, int] = {}

    def set_counts(self, counts: Dict[str, int]):
        self._counts = dict(counts or {})
        self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w = float(self.width())
        h = float(self.height())
        p.fillRect(QRectF(0, 0, w, h), QColor(PALETTE["bg_main"]))

        items = [
            ("TCP", int(self._counts.get("TCP", 0)), "#3B82F6"),
            ("UDP", int(self._counts.get("UDP", 0)), "#10B981"),
            ("DNS", int(self._counts.get("DNS", 0)), "#EAB308"),
            ("HTTP", int(self._counts.get("HTTP", 0)), "#8B5CF6"),
            ("FTP", int(self._counts.get("FTP", 0)), "#06B6D4"),
            ("ALERTS", int(self._counts.get("ALERTS", 0)), PALETTE["critical"]),
        ]
        max_v = max([v for _, v, _ in items] + [1])

        pad_t, pad_b = 10.0, 10.0
        row_h = max(18.0, (h - pad_t - pad_b) / len(items))
        bar_l = 64.0
        bar_r = max(bar_l + 20.0, w - 68.0)
        bar_w = bar_r - bar_l

        p.setFont(QFont("Consolas", 8))

        for idx, (label, val, color_hex) in enumerate(items):
            cy = pad_t + idx * row_h + row_h / 2.0

            # Left label
            p.setPen(QPen(QColor(PALETTE["text_secondary"])))
            p.drawText(
                QRectF(10, cy - 8, bar_l - 16, 16),
                Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                label,
            )

            # Background track
            track_rect = QRectF(bar_l, cy - 4.5, bar_w, 9.0)
            p.setPen(QPen(QColor(PALETTE["border"]), 1.0))
            p.setBrush(QBrush(QColor("#17191E")))
            p.drawRoundedRect(track_rect, 3.0, 3.0)

            # Active bar
            if val > 0:
                fill_w = max(4.0, bar_w * (float(val) / float(max_v)))
                fill_rect = QRectF(bar_l, cy - 4.5, fill_w, 9.0)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QBrush(QColor(color_hex)))
                p.drawRoundedRect(fill_rect, 3.0, 3.0)

            # Right numeric readout
            p.setPen(QPen(QColor(PALETTE["text_primary"])))
            p.drawText(
                QRectF(bar_r + 6, cy - 8, w - bar_r - 14, 16),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                f"{val:,}",
            )

        p.end()


class AttackTimelineWidget(QWidget):
    """
    Interactive Multi-Lane Chronological Attack Timeline.
    Plots real security alerts as solid circles on CRITICAL / HIGH / MEDIUM / LOW
    lanes, and simulated events as hollow blue diamonds on the dedicated SIMULATED lane.
    Clicking any event emits `event_selected(dict)`.
    """

    event_selected = Signal(dict)

    LANES = [
        ("CRITICAL", PALETTE["critical"]),
        ("HIGH", PALETTE["high"]),
        ("MEDIUM", PALETTE["medium"]),
        ("LOW", PALETTE["low"]),
        ("SIMULATED", PALETTE["simulated"]),
    ]

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setMinimumHeight(165)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._events: List[Dict[str, Any]] = []
        self._hit_boxes: List[Tuple[QPointF, Dict[str, Any]]] = []
        self._selected_id: Optional[Any] = None

    def set_events(self, events: List[Dict[str, Any]]):
        # Chronological order (oldest left -> newest right), capped at 120 markers for clarity
        self._events = list(events[-120:]) if events else []
        self.update()

    def mousePressEvent(self, event: QMouseEvent):
        pos = event.position()
        best_dist = 18.0
        best_item: Optional[Dict[str, Any]] = None
        for pt, item in self._hit_boxes:
            dist = ((pt.x() - pos.x()) ** 2 + (pt.y() - pos.y()) ** 2) ** 0.5
            if dist <= best_dist:
                best_dist = dist
                best_item = item
        if best_item is not None:
            self._selected_id = best_item.get("id") or best_item.get("timestamp")
            self.event_selected.emit(best_item)
            self.update()

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w = float(self.width())
        h = float(self.height())
        p.fillRect(QRectF(0, 0, w, h), QColor(PALETTE["bg_main"]))

        pad_l, pad_r, pad_t, pad_b = 86.0, 22.0, 18.0, 24.0
        plot_w = max(20.0, w - pad_l - pad_r)
        plot_h = max(20.0, h - pad_t - pad_b)
        lane_step = plot_h / float(len(self.LANES))

        p.setFont(QFont("Consolas", 8))
        lane_y_map: Dict[str, float] = {}

        for idx, (lane_name, color_hex) in enumerate(self.LANES):
            ly = pad_t + idx * lane_step + lane_step / 2.0
            lane_y_map[lane_name] = ly

            # Lane label
            p.setPen(QPen(QColor(color_hex)))
            p.drawText(
                QRectF(8, ly - 8, pad_l - 14, 16),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                lane_name,
            )

            # Lane guide line
            guide_style = Qt.PenStyle.DashLine if lane_name == "SIMULATED" else Qt.PenStyle.SolidLine
            p.setPen(QPen(QColor("#20232B"), 1.0, guide_style))
            p.drawLine(QPointF(pad_l, ly), QPointF(w - pad_r, ly))

        # Legend in bottom strip
        p.setPen(QPen(QColor(PALETTE["text_muted"])))
        p.drawText(
            QRectF(pad_l, h - 19, plot_w, 16),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            "Solid Circle = Real Network Detection   |   Hollow Diamond = Simulated Event (Excluded from Real Threats)   |   Click marker to inspect",
        )

        self._hit_boxes.clear()
        if not self._events:
            p.setPen(QPen(QColor(PALETTE["text_muted"])))
            p.drawText(
                QRectF(pad_l, pad_t, plot_w, plot_h),
                Qt.AlignmentFlag.AlignCenter,
                "No security events match current timeline filter.",
            )
            p.end()
            return

        n = len(self._events)
        for idx, ev in enumerate(self._events):
            if n == 1:
                x = pad_l + plot_w / 2.0
            else:
                x = pad_l + (idx / float(n - 1)) * plot_w

            is_sim = bool(ev.get("is_simulated", False))
            sev = str(ev.get("severity", "LOW")).upper()
            lane_key = "SIMULATED" if is_sim else (sev if sev in lane_y_map else "LOW")
            y = lane_y_map[lane_key]
            col = QColor(PALETTE["simulated"] if is_sim else PALETTE.get(sev.lower(), PALETTE["low"]))

            pt = QPointF(x, y)
            self._hit_boxes.append((pt, ev))
            ev_key = ev.get("id") or ev.get("timestamp")
            is_selected = (self._selected_id is not None and ev_key == self._selected_id)

            if is_selected:
                p.setPen(QPen(QColor("#FFFFFF"), 1.6))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawEllipse(pt, 8.5, 8.5)

            if is_sim:
                # Hollow diamond for SIMULATED_EVENT
                diamond = QPolygonF([
                    QPointF(x, y - 5.2),
                    QPointF(x + 5.2, y),
                    QPointF(x, y + 5.2),
                    QPointF(x - 5.2, y),
                ])
                p.setPen(QPen(col, 1.6))
                p.setBrush(QBrush(QColor(PALETTE["bg_main"])))
                p.drawPolygon(diamond)
            else:
                # Solid anti-aliased circle for Real Detection
                radius = 5.0 if sev in ("CRITICAL", "HIGH") else 4.2
                p.setPen(QPen(QColor("#121316"), 1.0))
                p.setBrush(QBrush(col))
                p.drawEllipse(pt, radius, radius)

        p.end()
