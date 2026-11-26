"""
Home-NIDS v2.9 - Explainable Network Security Score Engine (Phase 3.3)
======================================================================
Calculates an explainable, deterministic 0-100 Network Security Score from
measurable telemetry factors:
1. Unknown / Unverified LAN devices (`NEW / UNKNOWN`)
2. Untrusted / Flagged LAN devices (`UNTRUSTED`)
3. Verified High & Critical real security alerts (`CRITICAL`, `HIGH`)
4. Repeated suspicious behavior & anomalies (`MEDIUM`, `LOW`, burst repeats)
5. Router security posture (only when reliably available; missing telemetry
   is explicitly distinguished from a verified secure result)

Simulated events (`is_simulated=True`) are strictly excluded from penalties.
Persists historical score snapshots into SQLite (`analytics_history`) and
explains why the score increased or decreased.
"""

import json
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from src.models.database import get_db


class SecurityScoreEngine:
    """Calculates and tracks the 0-100 Network Security Score with factor breakdown."""

    def __init__(self):
        self._last_recorded_score: Optional[int] = None
        self._last_record_time: float = 0.0
        self._last_factors: Dict[str, int] = {}

    def evaluate(
        self,
        alerts: List[Dict[str, Any]],
        discovered_devices: Dict[str, Dict[str, Any]],
        registered_devices: Dict[str, Dict[str, Any]],
        router_info: Dict[str, Any],
        engine_stats: Dict[str, Any],
    ) -> Dict[str, Any]:
        # 1. Separate active real alerts from simulated, resolved, or false-positive alerts
        # (simulated test alerts shouldn't lower the real network score)
        real_alerts = [
            a for a in alerts
            if not a.get("is_simulated", False)
            and str(a.get("status", "OPEN")).upper() not in ("FALSE_POSITIVE", "RESOLVED")
        ]
        sim_alerts_count = sum(1 for a in alerts if a.get("is_simulated", False))

        crit_cnt = sum(1 for a in real_alerts if str(a.get("severity", "")).upper() == "CRITICAL")
        high_cnt = sum(1 for a in real_alerts if str(a.get("severity", "")).upper() == "HIGH")
        med_cnt = sum(1 for a in real_alerts if str(a.get("severity", "")).upper() == "MEDIUM")
        low_cnt = sum(1 for a in real_alerts if str(a.get("severity", "")).upper() == "LOW")
        repeated_bursts = sum(1 for a in real_alerts if int(a.get("hit_count", 1)) > 1)

        # 2. Device trust posture from LAN Discovery & Registry
        online_unknown = 0
        online_untrusted = 0
        online_trusted = 0
        for dev in discovered_devices.values():
            if not dev.get("online", False):
                continue
            t = dev.get("trust_status", "NEW / UNKNOWN")
            if t == "NEW / UNKNOWN":
                online_unknown += 1
            elif t in ("UNTRUSTED", "BLOCKED"):
                online_untrusted += 1
            else:
                online_trusted += 1

        # 3. Router telemetry check (distinguish missing data from secure result)
        gw_ip = router_info.get("gateway_ip") or ""
        admin_port = router_info.get("http_admin_port")
        router_penalty = 0
        if not gw_ip:
            router_status_note = "UNVERIFIED (Gateway not yet probed — no penalty applied)"
        elif admin_port in (80, 8080):
            router_penalty = 5
            router_status_note = f"HTTP Admin Port {admin_port} open over cleartext (-5 pts)"
        else:
            router_status_note = f"Gateway {gw_ip} reachable; no cleartext HTTP admin port exposed (0 pts)"

        # 4. Calculate bounded, explainable deductions
        pen_unknown = min(20, online_unknown * 4)
        pen_untrusted = min(24, online_untrusted * 8)
        pen_crit_high = min(40, crit_cnt * 12 + high_cnt * 7)
        pen_suspicious = min(15, med_cnt * 3 + low_cnt * 1 + repeated_bursts * 2)
        pen_router = router_penalty

        total_deduction = pen_unknown + pen_untrusted + pen_crit_high + pen_suspicious + pen_router
        score = max(0, min(100, 100 - total_deduction))

        # 5. Telemetry completeness classification (never confuse missing data with verified security)
        pkts = int(engine_stats.get("packets_captured", 0))
        has_discovery = len(discovered_devices) > 0
        has_router = bool(gw_ip)
        has_traffic = pkts > 0 or len(real_alerts) > 0

        missing_sources = []
        if not has_traffic:
            missing_sources.append("Live Packet Capture")
        if not has_discovery:
            missing_sources.append("LAN ARP Discovery")
        if not has_router:
            missing_sources.append("Gateway Probe")

        if len(missing_sources) >= 2:
            completeness = "LIMITED TELEMETRY (Standby — start capture & scan LAN for full assessment)"
        elif len(missing_sources) == 1:
            completeness = f"PARTIAL TELEMETRY (Missing: {missing_sources[0]})"
        else:
            completeness = "FULL TELEMETRY VERIFIED (Traffic + LAN Discovery + Gateway)"

        factors = [
            {
                "name": "Verified High/Critical Threats",
                "deduction": -pen_crit_high,
                "max_deduction": -40,
                "detail": f"{crit_cnt} Critical (-12 ea), {high_cnt} High (-7 ea) real alerts",
            },
            {
                "name": "Untrusted / Flagged Endpoints",
                "deduction": -pen_untrusted,
                "max_deduction": -24,
                "detail": f"{online_untrusted} online untrusted device(s) (-8 ea)",
            },
            {
                "name": "Unverified / New LAN Devices",
                "deduction": -pen_unknown,
                "max_deduction": -20,
                "detail": f"{online_unknown} online unknown device(s) (-4 ea)",
            },
            {
                "name": "Suspicious Activity & Anomalies",
                "deduction": -pen_suspicious,
                "max_deduction": -15,
                "detail": f"{med_cnt} Medium (-3 ea), {low_cnt} Low (-1 ea), {repeated_bursts} repeated bursts (-2 ea)",
            },
            {
                "name": "Gateway / Router Posture",
                "deduction": -pen_router,
                "max_deduction": -5,
                "detail": router_status_note,
            },
        ]

        current_factor_map = {
            "High/Critical Threats": pen_crit_high,
            "Untrusted Endpoints": pen_untrusted,
            "Unknown LAN Devices": pen_unknown,
            "Suspicious Anomalies": pen_suspicious,
            "Router Posture": pen_router,
        }

        delta_explanation = self._explain_delta(score, current_factor_map)
        self._persist_snapshot_if_needed(score, pkts, int(engine_stats.get("bytes_total", 0)), len(real_alerts), current_factor_map, completeness)

        if score >= 85:
            grade = "STRONG"
        elif score >= 70:
            grade = "MODERATE"
        elif score >= 50:
            grade = "ELEVATED RISK"
        else:
            grade = "CRITICAL RISK"

        return {
            "score": score,
            "grade": grade,
            "completeness": completeness,
            "delta_explanation": delta_explanation,
            "factors": factors,
            "real_alerts_count": len(real_alerts),
            "simulated_excluded_count": sim_alerts_count,
            "online_trusted": online_trusted,
            "online_unknown": online_unknown,
            "online_untrusted": online_untrusted,
            "history": self.get_score_history(limit=25),
        }

    def _explain_delta(self, new_score: int, new_factors: Dict[str, int]) -> str:
        if self._last_recorded_score is None:
            active_penalties = [f"{k} (-{v})" for k, v in new_factors.items() if v > 0]
            if not active_penalties:
                return "Baseline assessment: 0 active risk deductions."
            return "Active deductions: " + ", ".join(active_penalties)

        diff = new_score - self._last_recorded_score
        if diff == 0:
            active_penalties = [f"{k} (-{v})" for k, v in new_factors.items() if v > 0]
            return ("No score change. Active deductions: " + ", ".join(active_penalties)) if active_penalties else "Score stable at 100/100 (0 deductions)."

        changes = []
        for k, new_pen in new_factors.items():
            old_pen = self._last_factors.get(k, 0)
            if new_pen > old_pen:
                changes.append(f"{k} penalty increased by -{new_pen - old_pen} pts")
            elif new_pen < old_pen:
                changes.append(f"{k} improved by +{old_pen - new_pen} pts")

        direction = f"Increased by +{diff} pts" if diff > 0 else f"Decreased by {diff} pts"
        return f"{direction}: " + ("; ".join(changes) if changes else "Telemetry updated.")

    def _persist_snapshot_if_needed(
        self,
        score: int,
        pkts: int,
        bytes_total: int,
        real_alerts: int,
        factor_map: Dict[str, int],
        completeness: str,
    ):
        now = time.time()
        score_changed = (self._last_recorded_score is None or score != self._last_recorded_score)
        if not score_changed and (now - self._last_record_time) < 30.0:
            return

        self._last_recorded_score = score
        self._last_record_time = now
        self._last_factors = dict(factor_map)

        try:
            db = get_db()
            with db._lock:
                conn = db._connect()
                try:
                    with conn:
                        conn.execute(
                            """
                            INSERT INTO analytics_history (
                                timestamp, packets_captured, bytes_total, real_alerts, security_score, metrics_json
                            ) VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (
                                datetime.now().isoformat(timespec="seconds"),
                                pkts,
                                bytes_total,
                                real_alerts,
                                score,
                                json.dumps({"factors": factor_map, "completeness": completeness}),
                            ),
                        )
                finally:
                    db._close_conn(conn)
        except Exception:
            pass

    def get_score_history(self, limit: int = 25) -> List[Dict[str, Any]]:
        try:
            db = get_db()
            with db._lock:
                conn = db._connect()
                try:
                    rows = conn.execute(
                        """
                        SELECT timestamp, security_score, real_alerts, metrics_json
                        FROM (
                            SELECT id, timestamp, security_score, real_alerts, metrics_json
                            FROM analytics_history
                            WHERE security_score IS NOT NULL
                            ORDER BY id DESC LIMIT ?
                        ) ORDER BY id ASC
                        """,
                        (int(limit),),
                    ).fetchall()
                    return [
                        {
                            "timestamp": r["timestamp"],
                            "score": int(r["security_score"]),
                            "real_alerts": int(r["real_alerts"]),
                        }
                        for r in rows
                    ]
                finally:
                    db._close_conn(conn)
        except Exception:
            return []
