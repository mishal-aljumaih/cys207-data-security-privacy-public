"""
Home-NIDS v3.1 - Statistical Traffic Anomaly Detector
=====================================================
Statistical baseline learning and real-time traffic anomaly detection:
- Per-host and global sliding-window byte rate & packet rate tracking
- Welford / EWMA packet size & inter-arrival time baseline profiling
- TCP LRO/TSO offload awareness (normalizes coalesced segment size for Z-score)
- Strict simulation isolation (simulated packets never alter real baselines)
- Destination port / IP fan-out spike detection
- Time-series history for real-time dashboard charts
"""

import math
import os
import threading
import time
from collections import deque
from typing import Any, Dict, List, Optional

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ANOMALY_BASELINE_FILE = os.path.join(PROJECT_ROOT, "data", "anomaly_baselines.json")


class HostTrafficProfile:
    """Tracks statistical traffic baseline for an individual IP address."""

    def __init__(self, window_sec: int = 30):
        self.window_sec = window_sec
        self.packet_count = 0
        self.total_bytes = 0
        self.first_seen = time.time()
        self.last_seen = self.first_seen

        # Welford online mean/variance for packet size
        self.mean_pkt_size = 0.0
        self.m2_pkt_size = 0.0

        # Inter-arrival time tracking
        self.mean_iat = 0.1
        self.std_iat = 0.05

        # Sliding window of (timestamp, packet_size, dst_ip)
        self.window_events: deque = deque(maxlen=2000)

        # Baseline bytes/sec and packets/sec (EWMA)
        self.baseline_bps = 1000.0
        self.baseline_pps = 5.0
        self.windows_observed = 0

    def update(
        self,
        packet_size: int,
        dst_ip: str,
        timestamp: float,
        is_simulated: bool = False,
        is_tcp_lro: bool = False,
    ) -> Dict[str, Any]:
        """
        Update profile with a new packet and compute anomaly metrics.
        When `is_simulated=True`, computes current window metrics without mutating
        the learned Welford/EWMA baseline parameters.
        """
        # if TCP LRO/TSO combined multiple packets into a huge buffer, cap it to normal MTU
        effective_pkt_size = min(packet_size, 1460) if is_tcp_lro else packet_size

        # Compute packet-size Z-score before updating Welford stats (require >= 25 warmup packets)
        pkt_zscore = 0.0
        if self.packet_count >= 25 and not is_tcp_lro:
            variance = self.m2_pkt_size / max(1, (self.packet_count - 1))
            std = max(math.sqrt(variance), 120.0)
            pkt_zscore = abs(effective_pkt_size - self.mean_pkt_size) / std

        if not is_simulated:
            self.packet_count += 1
            self.total_bytes += packet_size

            if self.packet_count > 1:
                iat = max(0.0, timestamp - self.last_seen)
                self.mean_iat = 0.9 * self.mean_iat + 0.1 * iat
                self.std_iat = max(0.001, 0.9 * self.std_iat + 0.1 * abs(iat - self.mean_iat))

            # Controlled Welford update: avoid poisoning packet-size baseline with extreme outliers
            if pkt_zscore < 4.0:
                delta = effective_pkt_size - self.mean_pkt_size
                self.mean_pkt_size += delta / self.packet_count
                delta2 = effective_pkt_size - self.mean_pkt_size
                self.m2_pkt_size += delta * delta2

        self.last_seen = timestamp

        # Prune expired sliding window events
        cutoff = timestamp - self.window_sec
        while self.window_events and self.window_events[0][0] < cutoff:
            self.window_events.popleft()

        self.window_events.append((timestamp, packet_size, dst_ip))

        # Compute current window rates
        window_span = max(1.0, min(self.window_sec, timestamp - self.first_seen))
        window_bytes = sum(e[1] for e in self.window_events)
        window_pkts = len(self.window_events)
        unique_dsts = len({e[2] for e in self.window_events})

        current_bps = window_bytes / window_span
        current_pps = window_pkts / window_span

        bps_ratio = current_bps / max(self.baseline_bps, 100.0)
        pps_ratio = current_pps / max(self.baseline_pps, 1.0)

        # Slowly adapt baseline (EWMA) only for real traffic when not in an extreme spike
        if not is_simulated:
            self.windows_observed += 1
            alpha = 0.05 if self.windows_observed > 20 else 0.2
            if bps_ratio < 5.0:
                self.baseline_bps = (1 - alpha) * self.baseline_bps + alpha * max(current_bps, 100.0)
            if pps_ratio < 5.0:
                self.baseline_pps = (1 - alpha) * self.baseline_pps + alpha * max(current_pps, 1.0)

        return {
            "pkt_zscore": pkt_zscore,
            "current_bps": current_bps,
            "current_pps": current_pps,
            "bps_ratio": bps_ratio,
            "pps_ratio": pps_ratio,
            "window_bytes": window_bytes,
            "window_pkts": window_pkts,
            "unique_dsts": unique_dsts,
        }


class TrafficAnomalyDetector:
    """
    Statistical Traffic Anomaly Detector for Home-NIDS v3.2.
    """

    SURGE_BYTES_WINDOW = 50 * 1024 * 1024  # 50 MB within 30s window
    HIGH_PPS_THRESHOLD = 180.0             # 180 packets/sec from single host
    FANOUT_THRESHOLD = 15                  # 15 unique destination IPs in window
    PKT_ZSCORE_THRESHOLD = 4.0
    ALERT_COOLDOWN_SEC = 60.0
    MAX_TRACKED_HOSTS = 500

    def __init__(self, window_sec: int = 30):
        self.window_sec = window_sec
        self.host_profiles: Dict[str, HostTrafficProfile] = {}
        self.lock = threading.Lock()
        self.baseline_file = ANOMALY_BASELINE_FILE
        self._last_baseline_save = 0.0
        self._alert_cooldowns: Dict[str, float] = {}

        self.timeseries: deque = deque(maxlen=120)
        self._current_bucket_sec = int(time.time())
        self._current_bucket_bytes = 0
        self._current_bucket_pkts = 0
        self._current_bucket_anomalies = 0

        self.total_anomalies = 0
        self.recent_anomalies: deque = deque(maxlen=200)
        self.load_baselines()

    def load_baselines(self):
        """Restore Welford and EWMA host profiles from disk across restarts."""
        try:
            from src.models.storage import _read_json
            data = _read_json(self.baseline_file, {})
            if not isinstance(data, dict):
                return
            for ip, prof_data in data.get("hosts", {}).items():
                if not isinstance(prof_data, dict):
                    continue
                p = HostTrafficProfile(self.window_sec)
                p.packet_count = int(prof_data.get("packet_count", 0))
                p.total_bytes = int(prof_data.get("total_bytes", 0))
                p.mean_pkt_size = float(prof_data.get("mean_pkt_size", 0.0))
                p.m2_pkt_size = float(prof_data.get("m2_pkt_size", 0.0))
                p.mean_iat = float(prof_data.get("mean_iat", 0.1))
                p.std_iat = float(prof_data.get("std_iat", 0.05))
                p.baseline_bps = float(prof_data.get("baseline_bps", 1000.0))
                p.baseline_pps = float(prof_data.get("baseline_pps", 5.0))
                p.windows_observed = int(prof_data.get("windows_observed", 0))
                self.host_profiles[str(ip)] = p
        except Exception:
            pass

    def save_baselines(self, force: bool = False, is_simulated: bool = False):
        """Atomically persist Welford/EWMA host baselines to disk (never persists simulated runs)."""
        if is_simulated:
            return
        now = time.time()
        if not force and (now - self._last_baseline_save) < 5.0:
            return
        try:
            from src.models.storage import _write_json
            with self.lock:
                hosts_out = {}
                for ip, p in self.host_profiles.items():
                    if p.packet_count <= 0:
                        continue
                    hosts_out[ip] = {
                        "packet_count": p.packet_count,
                        "total_bytes": p.total_bytes,
                        "mean_pkt_size": round(p.mean_pkt_size, 3),
                        "m2_pkt_size": round(p.m2_pkt_size, 3),
                        "mean_iat": round(p.mean_iat, 5),
                        "std_iat": round(p.std_iat, 5),
                        "baseline_bps": round(p.baseline_bps, 2),
                        "baseline_pps": round(p.baseline_pps, 2),
                        "windows_observed": p.windows_observed,
                    }
                payload = {
                    "updated_at": now,
                    "detector_type": "Online Statistical Welford Variance & EWMA Rate Baseline",
                    "hosts": hosts_out,
                }
            _write_json(self.baseline_file, payload)
            self._last_baseline_save = now
        except Exception:
            pass

    def _roll_timeseries(self, timestamp: float, packet_size: int, is_anomalous: bool):
        sec = int(timestamp)
        if sec > self._current_bucket_sec:
            self.timeseries.append({
                "timestamp": self._current_bucket_sec,
                "bytes": self._current_bucket_bytes,
                "packets": self._current_bucket_pkts,
                "anomalies": self._current_bucket_anomalies,
            })
            gap = min(5, sec - self._current_bucket_sec - 1)
            for g in range(1, gap + 1):
                self.timeseries.append({
                    "timestamp": self._current_bucket_sec + g,
                    "bytes": 0,
                    "packets": 0,
                    "anomalies": 0,
                })
            self._current_bucket_sec = sec
            self._current_bucket_bytes = 0
            self._current_bucket_pkts = 0
            self._current_bucket_anomalies = 0

        self._current_bucket_bytes += packet_size
        self._current_bucket_pkts += 1
        if is_anomalous:
            self._current_bucket_anomalies += 1

    def analyze_packet(
        self,
        src_ip: str,
        dst_ip: str,
        packet_size: int,
        timestamp: Optional[float] = None,
        is_simulated: bool = False,
        is_tcp_lro: bool = False,
    ) -> Dict[str, Any]:
        now = timestamp if timestamp is not None else time.time()

        with self.lock:
            if src_ip not in self.host_profiles:
                if len(self.host_profiles) >= self.MAX_TRACKED_HOSTS:
                    oldest_ip = min(self.host_profiles, key=lambda k: self.host_profiles[k].last_seen)
                    self.host_profiles.pop(oldest_ip, None)
                self.host_profiles[src_ip] = HostTrafficProfile(self.window_sec)

            profile = self.host_profiles[src_ip]
            metrics = profile.update(
                packet_size,
                dst_ip,
                now,
                is_simulated=is_simulated,
                is_tcp_lro=is_tcp_lro,
            )

            reasons: List[str] = []
            indicators: List[str] = []
            score = 0.0
            severity = "low"

            # 1. Volumetric surge check (single-metric capped at MEDIUM unless extreme or corroborated)
            has_surge = metrics["window_bytes"] >= self.SURGE_BYTES_WINDOW
            is_extreme_surge = metrics["window_bytes"] >= (self.SURGE_BYTES_WINDOW * 3)
            if has_surge:
                indicators.append("surge")
                score = max(score, 0.85 if is_extreme_surge else 0.65)
                severity = "medium"
                mb = metrics["window_bytes"] / (1024 * 1024)
                reasons.append(f"Traffic surge: {mb:.2f} MB in {self.window_sec}s window")

            # 2. Packet rate spike check (requires >= 30 warmup packets & sustained window)
            has_rate_spike = (
                metrics["current_pps"] >= self.HIGH_PPS_THRESHOLD
                or (
                    profile.packet_count >= 30
                    and metrics["window_pkts"] >= 100
                    and metrics["pps_ratio"] >= 8.0
                )
            )
            if has_rate_spike:
                indicators.append("rate")
                score = max(score, min(0.85, 0.58 + (metrics["pps_ratio"] / 25.0)))
                severity = "medium"
                reasons.append(
                    f"Packet rate spike: {metrics['current_pps']:.1f} pkt/s "
                    f"({metrics['pps_ratio']:.1f}x baseline {profile.baseline_pps:.1f} pkt/s)"
                )

            # 3. Abnormal packet size check (Z-score >= 4.0 -> LOW or MEDIUM only, never HIGH/CRITICAL)
            if not is_tcp_lro and metrics["pkt_zscore"] >= self.PKT_ZSCORE_THRESHOLD and packet_size > 1522:
                indicators.append("zscore")
                score = max(score, min(0.75, 0.56 + (metrics["pkt_zscore"] - 4.0) * 0.05))
                if metrics["pkt_zscore"] >= 6.0 and severity == "low":
                    severity = "medium"
                reasons.append(
                    f"Anomalous non-LRO packet size: {packet_size} B "
                    f"(Z={metrics['pkt_zscore']:.2f} vs Welford mean {profile.mean_pkt_size:.0f} B)"
                )

            # 4. High destination fan-out (horizontal scan / worm behavior)
            has_fanout = metrics["unique_dsts"] >= self.FANOUT_THRESHOLD
            if has_fanout:
                indicators.append("fanout")
                score = max(score, 0.82)
                if severity == "low":
                    severity = "medium"
                reasons.append(
                    f"High destination fan-out: {metrics['unique_dsts']} unique hosts contacted in {self.window_sec}s"
                )

            # Reserve HIGH / CRITICAL strictly for corroborated multi-indicator anomalies
            if len(indicators) >= 2:
                if is_extreme_surge and ("rate" in indicators or "fanout" in indicators):
                    severity = "critical"
                    score = max(score, 0.92)
                elif ("rate" in indicators and "fanout" in indicators) or ("surge" in indicators and "fanout" in indicators):
                    severity = "high"
                    score = max(score, 0.88)
                elif severity == "low":
                    severity = "medium"

            is_anomalous = score >= 0.55 and len(reasons) > 0
            reason_str = "; ".join(reasons) if reasons else "Normal traffic pattern"

            alert_suppressed = False
            if is_anomalous:
                ckey = f"{src_ip}|{'+'.join(sorted(indicators))}"
                last_alert_ts = self._alert_cooldowns.get(ckey, 0.0)
                if (now - last_alert_ts) < self.ALERT_COOLDOWN_SEC:
                    alert_suppressed = True
                else:
                    if len(self._alert_cooldowns) >= self.MAX_TRACKED_HOSTS:
                        oldest_ck = next(iter(self._alert_cooldowns))
                        self._alert_cooldowns.pop(oldest_ck, None)
                    self._alert_cooldowns[ckey] = now

            self._roll_timeseries(now, packet_size, is_anomalous)

            if is_anomalous and not alert_suppressed:
                self.total_anomalies += 1
                self.recent_anomalies.append({
                    "timestamp": now,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "score": round(score, 3),
                    "severity": severity.upper(),
                    "reason": reason_str,
                    "packet_size": packet_size,
                })

            return {
                "is_anomalous": is_anomalous,
                "alert_suppressed": alert_suppressed,
                "indicators": indicators,
                "score": round(score, 3),
                "reason": reason_str,
                "severity": severity,
                "metrics": metrics,
            }

    def get_timeseries(self, last_n: int = 60) -> List[Dict[str, Any]]:
        with self.lock:
            items = list(self.timeseries)
            items.append({
                "timestamp": self._current_bucket_sec,
                "bytes": self._current_bucket_bytes,
                "packets": self._current_bucket_pkts,
                "anomalies": self._current_bucket_anomalies,
            })
            return items[-last_n:]

    def get_summary(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "tracked_hosts": len(self.host_profiles),
                "total_anomalies": self.total_anomalies,
                "recent_anomalies": list(self.recent_anomalies)[-20:],
            }
