"""
Home-NIDS v3.1 - Statistical Behavioral & Anomaly Threat Detector
=================================================================
Online statistical & behavioral threat detection using:
- Exponential Moving Average (EMA) & Z-Score packet size anomaly analysis
  (with TCP LRO/TSO offload false-positive immunity and simulation isolation)
- Destination-aware TCP SYN flood & connection rate spike detection
- Service-labeled authentication brute-force frequency detection
- Direction-verified outbound data exfiltration burst detection
- High-risk TLD, subdomain length, and Shannon-entropy DGA / DNS tunneling analysis
- Strict memory bounds (`MAX_TRACKED_HOSTS = 500`) across all state maps
"""

import ipaddress
import math
import os
import threading
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from scapy.all import DNS, DNSQR, TCP, UDP

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ML_BASELINE_FILE = os.path.join(PROJECT_ROOT, "data", "ml_baselines.json")


_LAN_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)


def _is_private_or_local_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _LAN_NETWORKS)
    except ValueError:
        # Allow synthetic unit-test host identifiers like 'test_ip'
        return not ("." in ip_str or ":" in ip_str)


def _shannon_entropy(text: str) -> float:
    # higher entropy in a domain name usually means random DGA or DNS tunneling
    if not text:
        return 0.0
    n = float(len(text))
    counts = Counter(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


class ThreatSeverity(Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class MLThreat:
    """Represents a detected threat with heuristic confidence score."""
    type: str
    severity: ThreatSeverity
    confidence: float  # 0.0 to 1.0
    description: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "severity": self.severity.value if isinstance(self.severity, ThreatSeverity) else str(self.severity),
            "confidence": round(self.confidence, 3),
            "description": self.description,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
        }

    def get(self, key: str, default: Any = None) -> Any:
        return self.to_dict().get(key, default)

    def __getitem__(self, key: str) -> Any:
        return self.to_dict()[key]


class MLThreatDetector:
    """
    Online Statistical & Behavioral Threat Detection Engine (EMA / Z-Score / Entropy).
    """

    PORT_SCAN_THRESHOLD = 15
    BRUTE_FORCE_THRESHOLD = 20
    TRAFFIC_SPIKE_ZSCORE = 4.0
    ZSCORE_WARMUP_SAMPLES = 30
    CONNECTION_RATE_SPIKE = 30
    ALERT_COOLDOWN_SEC = 60.0
    MAX_TRACKED_HOSTS = 500

    AUTH_PORTS = {21, 22, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379}
    AUTH_PORT_NAMES = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        445: "SMB",
        1433: "MSSQL",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        5900: "VNC",
        6379: "Redis",
    }
    LRO_WEB_PORTS = {80, 443, 8080, 8443}

    TRUSTED_DOMAIN_SUFFIXES = (
        "google.com", "googlevideo.com", "googleapis.com", "gstatic.com",
        "youtube.com", "ytimg.com", "youtu.be", "gmail.com",
        "microsoft.com", "outlook.com", "office.com", "office365.com", "live.com",
        "onedrive.com", "windowsupdate.com", "windows.com", "msftconnecttest.com",
        "cloudflare.com", "cloudflare-dns.com", "github.com", "githubusercontent.com",
        "apple.com", "icloud.com", "apple-dns.net", "mzstatic.com",
        "amazonaws.com", "a2z.com", "amazon.com", "ssl-images-amazon.com",
        "akamaihd.net", "akamaized.net", "akamai.net", "fastly.net", "cloudfront.net",
        "discord.com", "discordapp.com", "zoom.us",
        "netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net",
        "twitch.tv", "ttvnw.net", "spotify.com", "scdn.co",
        "whatsapp.net", "facebook.com", "fbcdn.net", "instagram.com",
        "ubuntu.com", "canonical.com", "mozilla.org", "firefox.com",
        "wikipedia.org", "reddit.com", "redd.it",
        "steampowered.com", "steamcontent.com", "playstation.net", "xboxlive.com",
        "digicert.com", "letsencrypt.org",
        "local", "arpa",
    )

    def __init__(self):
        self.lock = threading.Lock()

        # Bounded state tracking structures
        self.state_port_scan: Dict[Tuple[str, str], Dict] = {}
        self.state_brute_force: Dict[str, List[Dict]] = defaultdict(list)
        self.state_traffic_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self.state_large_packets: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
        self.state_connection_times: Dict[str, List[float]] = defaultdict(list)
        self.state_dst_syn_times: Dict[str, List[float]] = defaultdict(list)
        self.state_suspicious_port_cooldown: Dict[Tuple[str, str, int], float] = {}
        self.state_alert_cooldown: Dict[Tuple[str, str], float] = {}

        # Learned baseline statistics
        self.baseline_avg_packet_size: Dict[str, float] = {}
        self.baseline_std_packet_size: Dict[str, float] = {}
        self.baseline_sample_count: Dict[str, int] = defaultdict(int)
        self.baseline_connections_per_sec: Dict[str, float] = {}
        self.baseline_traffic_volume: Dict[str, float] = {}

        self.time_window = 60
        self.baseline_file = ML_BASELINE_FILE
        self._last_baseline_save = 0.0
        self.load_baselines()

    def load_baselines(self):
        """Restore persisted statistical baselines across restarts."""
        try:
            from src.models.storage import _read_json
            data = _read_json(self.baseline_file, {})
            if not isinstance(data, dict):
                return
            for k, v in data.get("avg_packet_size", {}).items():
                self.baseline_avg_packet_size[str(k)] = float(v)
            for k, v in data.get("std_packet_size", {}).items():
                self.baseline_std_packet_size[str(k)] = max(float(v), 120.0)
            for k, v in data.get("sample_count", {}).items():
                self.baseline_sample_count[str(k)] = int(v)
            for k, v in data.get("connections_per_sec", {}).items():
                self.baseline_connections_per_sec[str(k)] = float(v)
        except Exception:
            pass

    def save_baselines(self, force: bool = False, is_simulated: bool = False):
        """Atomically persist learned statistical baselines to disk (never persists simulated runs)."""
        if is_simulated:
            return
        now = time.time()
        if not force and (now - self._last_baseline_save) < 5.0:
            return
        try:
            from src.models.storage import _write_json
            with self.lock:
                payload = {
                    "updated_at": now,
                    "detector_type": "Online Statistical & Behavioral Heuristic (EMA / Z-Score)",
                    "avg_packet_size": dict(self.baseline_avg_packet_size),
                    "std_packet_size": dict(self.baseline_std_packet_size),
                    "sample_count": dict(self.baseline_sample_count),
                    "connections_per_sec": dict(self.baseline_connections_per_sec),
                }
            _write_json(self.baseline_file, payload)
            self._last_baseline_save = now
        except Exception:
            pass

    @staticmethod
    def _trim_dict(d: Dict[Any, Any], max_len: int):
        while len(d) > max_len:
            oldest = next(iter(d))
            d.pop(oldest, None)

    def _enforce_memory_bounds(self):
        """Evict oldest tracked host entries across all state maps if count exceeds MAX_TRACKED_HOSTS."""
        while len(self.baseline_avg_packet_size) > self.MAX_TRACKED_HOSTS:
            oldest_key = next(iter(self.baseline_avg_packet_size))
            self.baseline_avg_packet_size.pop(oldest_key, None)
            self.baseline_std_packet_size.pop(oldest_key, None)
            self.baseline_sample_count.pop(oldest_key, None)
            self.state_traffic_history.pop(oldest_key, None)

        self._trim_dict(self.state_traffic_history, self.MAX_TRACKED_HOSTS)
        self._trim_dict(self.state_port_scan, self.MAX_TRACKED_HOSTS)
        self._trim_dict(self.state_brute_force, self.MAX_TRACKED_HOSTS)
        self._trim_dict(self.state_large_packets, self.MAX_TRACKED_HOSTS)
        self._trim_dict(self.state_connection_times, self.MAX_TRACKED_HOSTS)
        self._trim_dict(self.state_dst_syn_times, self.MAX_TRACKED_HOSTS)
        self._trim_dict(self.state_suspicious_port_cooldown, self.MAX_TRACKED_HOSTS)
        self._trim_dict(self.state_alert_cooldown, self.MAX_TRACKED_HOSTS)

    def _calculate_zscore(self, value: float, mean: float, std: float) -> float:
        if std == 0 or std is None:
            return 0.0
        return abs(value - mean) / std

    def _update_baseline(self, key: str, value: float, is_simulated: bool = False):
        """Update baseline statistics with new data point (strictly skipped for simulated traffic)."""
        if is_simulated:
            return
        self.baseline_sample_count[key] += 1
        if key not in self.baseline_avg_packet_size:
            self.baseline_avg_packet_size[key] = float(value)
            self.baseline_std_packet_size[key] = 120.0
            self._enforce_memory_bounds()
            return

        old_mean = self.baseline_avg_packet_size[key]
        old_std = self.baseline_std_packet_size[key]

        new_mean = (old_mean * 9 + value) / 10
        diff = abs(value - old_mean)
        new_std = (old_std * 9 + diff) / 10

        self.baseline_avg_packet_size[key] = new_mean
        self.baseline_std_packet_size[key] = max(new_std, 120.0)
        self._enforce_memory_bounds()

    def _get_current_baseline(self, key: str) -> Tuple[float, float]:
        mean = self.baseline_avg_packet_size.get(key, 500.0)
        std = self.baseline_std_packet_size.get(key, 200.0)
        return mean, std

    def detect_port_scan(self, src_ip: str, dst_ip: str, dst_port: int) -> Optional[MLThreat]:
        pair = (src_ip, dst_ip)
        current_time = time.time()

        if pair not in self.state_port_scan:
            self.state_port_scan[pair] = {
                "first_seen": current_time,
                "ports": set(),
                "port_count": 0,
                "alerted": False,
            }
            self._trim_dict(self.state_port_scan, self.MAX_TRACKED_HOSTS)

        entry = self.state_port_scan[pair]
        if current_time - entry["first_seen"] > self.time_window:
            entry = {
                "first_seen": current_time,
                "ports": set(),
                "port_count": 0,
                "alerted": False,
            }
            self.state_port_scan[pair] = entry

        entry["ports"].add(dst_port)
        entry["port_count"] += 1

        if len(entry["ports"]) >= self.PORT_SCAN_THRESHOLD and not entry.get("alerted", False):
            entry["alerted"] = True
            confidence = min(0.95, 0.5 + (len(entry["ports"]) - self.PORT_SCAN_THRESHOLD) * 0.03)
            return MLThreat(
                type="PORT_SCAN",
                severity=ThreatSeverity.HIGH if len(entry["ports"]) > 20 else ThreatSeverity.MEDIUM,
                confidence=confidence,
                description=f"Port scan detected: {len(entry['ports'])} unique ports targeted",
                src_ip=src_ip,
                dst_ip=dst_ip,
            )
        return None

    def detect_brute_force(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: Optional[int] = None,
    ) -> Optional[MLThreat]:
        current_time = time.time()

        if dst_port in self.AUTH_PORTS:
            self.state_brute_force[src_ip].append({
                "timestamp": current_time,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
            })
            self._trim_dict(self.state_brute_force, self.MAX_TRACKED_HOSTS)

        self.state_brute_force[src_ip] = [
            conn for conn in self.state_brute_force[src_ip]
            if current_time - conn["timestamp"] < self.time_window
        ]

        if len(self.state_brute_force[src_ip]) >= self.BRUTE_FORCE_THRESHOLD:
            timestamps = sorted([c["timestamp"] for c in self.state_brute_force[src_ip]])
            time_span = timestamps[-1] - timestamps[0] if len(timestamps) > 1 else 1
            connections_per_sec = len(self.state_brute_force[src_ip]) / max(time_span, 1)
            confidence = min(0.95, 0.6 + (connections_per_sec / self.CONNECTION_RATE_SPIKE))
            attempt_count = len(self.state_brute_force[src_ip])
            svc_name = self.AUTH_PORT_NAMES.get(dst_port or 0, f"Port {dst_port}")

            self.state_brute_force[src_ip].clear()

            return MLThreat(
                type="BRUTE_FORCE",
                severity=ThreatSeverity.CRITICAL if connections_per_sec > 15 else ThreatSeverity.HIGH,
                confidence=confidence,
                description=f"Brute force attempt on {svc_name} (port {dst_port}): {attempt_count} rapid connections",
                src_ip=src_ip,
                dst_ip=dst_ip,
            )
        return None

    def detect_traffic_anomaly_zscore(
        self,
        src_ip: str,
        packet_size: int,
        timestamp: float,
        is_simulated: bool = False,
        is_tcp_lro: bool = False,
    ) -> Optional[MLThreat]:
        """
        Detect packet-size anomalies using Z-score analysis while filtering out
        normal NIC TCP Large Receive/Send Offload (LRO/TSO) coalesced segments
        and preventing simulated packets from mutating real baselines.
        """
        key = src_ip
        effective_size = min(packet_size, 1460) if is_tcp_lro else packet_size

        if not is_simulated:
            self.state_traffic_history[src_ip].append(effective_size)
            self._trim_dict(self.state_traffic_history, self.MAX_TRACKED_HOSTS)

        samples = self.baseline_sample_count.get(key, 0)
        has_baseline = key in self.baseline_avg_packet_size and samples >= self.ZSCORE_WARMUP_SAMPLES

        zscore = 0.0
        if has_baseline:
            mean, std = self._get_current_baseline(key)
            zscore = self._calculate_zscore(effective_size, mean, std)

        is_anomalous = (
            has_baseline
            and not is_tcp_lro
            and zscore >= self.TRAFFIC_SPIKE_ZSCORE
            and effective_size > 1522
        )

        if not is_anomalous and not is_simulated:
            self._update_baseline(key, effective_size, is_simulated=False)

        if is_anomalous:
            mean, std = self._get_current_baseline(key)
            # Cap single-metric packet-size Z-score anomalies at LOW or MEDIUM (never HIGH/CRITICAL)
            severity = ThreatSeverity.MEDIUM if zscore >= 6.0 else ThreatSeverity.LOW
            return MLThreat(
                type="TRAFFIC_ANOMALY",
                severity=severity,
                confidence=min(0.85, 0.55 + (zscore - self.TRAFFIC_SPIKE_ZSCORE) * 0.06),
                description=(
                    f"Unusual non-LRO packet size: {effective_size} bytes "
                    f"(Z-score: {zscore:.2f} vs baseline mean {mean:.0f}B ± {std:.0f}B)"
                ),
                src_ip=src_ip,
            )
        return None

    def detect_connection_rate_anomaly(
        self,
        src_ip: str,
        timestamp: float,
        dst_ip: str = "",
    ) -> Optional[MLThreat]:
        """
        Detect abnormal TCP SYN connection rates both per-source (outbound flood/scanner)
        and per-destination (targeted SYN flood against a LAN endpoint).
        """
        current_time = max(time.time(), timestamp)

        # 1. Per-Source SYN Rate Check
        self.state_connection_times[src_ip] = [
            t for t in self.state_connection_times[src_ip]
            if current_time - t < self.time_window
        ]
        self.state_connection_times[src_ip].append(timestamp)
        self._trim_dict(self.state_connection_times, self.MAX_TRACKED_HOSTS)

        if len(self.state_connection_times[src_ip]) >= 25:
            timestamps = sorted(self.state_connection_times[src_ip])
            time_span = max(timestamps[-1] - timestamps[0], 1.0)
            rate = len(timestamps) / time_span
            baseline_rate = self.baseline_connections_per_sec.get(src_ip, 5.0)
            if rate > baseline_rate * 5 and rate > self.CONNECTION_RATE_SPIKE:
                confidence = min(0.95, 0.6 + (rate / self.CONNECTION_RATE_SPIKE) * 0.2)
                self.state_connection_times[src_ip].clear()
                if dst_ip:
                    self.state_dst_syn_times.pop(dst_ip, None)
                return MLThreat(
                    type="CONNECTION_FLOOD",
                    severity=ThreatSeverity.HIGH if rate > 60 else ThreatSeverity.MEDIUM,
                    confidence=confidence,
                    description=f"Abnormal TCP SYN connection rate from {src_ip}: {rate:.2f} connections/sec",
                    src_ip=src_ip,
                    dst_ip=dst_ip or None,
                )

        # 2. Per-Destination Targeted SYN Flood Check (catches multi-source/spoofed SYN floods)
        if dst_ip:
            self.state_dst_syn_times[dst_ip] = [
                t for t in self.state_dst_syn_times[dst_ip]
                if current_time - t < 10.0
            ]
            self.state_dst_syn_times[dst_ip].append(timestamp)
            self._trim_dict(self.state_dst_syn_times, self.MAX_TRACKED_HOSTS)

            if len(self.state_dst_syn_times[dst_ip]) >= 35:
                d_ts = sorted(self.state_dst_syn_times[dst_ip])
                d_span = max(d_ts[-1] - d_ts[0], 1.0)
                d_rate = len(d_ts) / d_span
                if d_rate >= self.CONNECTION_RATE_SPIKE:
                    self.state_dst_syn_times[dst_ip].clear()
                    return MLThreat(
                        type="CONNECTION_FLOOD",
                        severity=ThreatSeverity.CRITICAL if d_rate > 60 else ThreatSeverity.HIGH,
                        confidence=min(0.95, 0.65 + (d_rate / 100.0)),
                        description=f"Targeted TCP SYN flood against destination {dst_ip}: {d_rate:.1f} SYN/sec",
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                    )

        return None

    def detect_suspicious_port_access(
        self,
        dst_port: int,
        src_ip: str,
        dst_ip: str,
    ) -> Optional[MLThreat]:
        suspicious_ports = {
            21: ("FTP", "File transfer - potential data exfiltration"),
            23: ("Telnet", "Unencrypted remote access"),
            445: ("SMB", "Windows file sharing - ransomware vector"),
            1433: ("MSSQL", "Database server access"),
            3306: ("MySQL", "Database server access"),
            5432: ("PostgreSQL", "Database server access"),
            6379: ("Redis", "In-memory database - common attack target"),
        }

        if dst_port in suspicious_ports:
            now = time.time()
            ckey = (src_ip, dst_ip, dst_port)
            last_alert = self.state_suspicious_port_cooldown.get(ckey, 0.0)
            if now - last_alert < 60.0:
                return None
            self.state_suspicious_port_cooldown[ckey] = now
            self._trim_dict(self.state_suspicious_port_cooldown, self.MAX_TRACKED_HOSTS)
            description = f"Access to {suspicious_ports[dst_port][1]} on port {dst_port}"
            return MLThreat(
                type="SUSPICIOUS_PORT_ACCESS",
                severity=ThreatSeverity.MEDIUM,
                confidence=0.75,
                description=description,
                src_ip=src_ip,
                dst_ip=dst_ip,
            )
        return None

    def detect_data_exfiltration_pattern(
        self,
        src_ip: str,
        packet_size: int,
        timestamp: float,
        dst_ip: str = "",
        is_tcp_lro: bool = False,
    ) -> Optional[MLThreat]:
        """
        Detect potential outbound data exfiltration patterns:
        - Requires `src_ip` to be a local/private host (never flags inbound CDN downloads from public servers).
        - If `dst_ip` is provided, requires `dst_ip` to be an external non-private IP (outbound transfer).
        - Excludes standard inbound LRO download segments.
        """
        if packet_size <= 10240:
            return None

        # Direction verification: source must be local/private, and destination (if specified) must be external
        if not _is_private_or_local_ip(src_ip):
            return None
        if dst_ip and _is_private_or_local_ip(dst_ip):
            return None
        if is_tcp_lro:
            return None

        now = timestamp or time.time()
        self.state_large_packets[src_ip].append(now)
        self._trim_dict(self.state_large_packets, self.MAX_TRACKED_HOSTS)

        while self.state_large_packets[src_ip] and now - self.state_large_packets[src_ip][0] > 60:
            self.state_large_packets[src_ip].popleft()

        recent_large = len(self.state_large_packets[src_ip])
        if recent_large >= 5:
            confidence = min(0.9, 0.5 + (recent_large / 10))
            self.state_large_packets[src_ip].clear()
            target_note = f" to external host {dst_ip}" if dst_ip else ""
            return MLThreat(
                type="POTENTIAL_EXFILTRATION",
                severity=ThreatSeverity.HIGH,
                confidence=confidence,
                description=f"Outbound data exfiltration pattern: {recent_large} large payloads (>10KB) sent{target_note} in 60s",
                src_ip=src_ip,
                dst_ip=dst_ip or None,
            )
        return None

    def detect_dns_tunneling(
        self,
        domain: str,
        src_ip: str,
    ) -> Optional[MLThreat]:
        """
        Detect suspicious DNS queries, high-risk TLDs, long tunneling labels,
        and high-entropy DGA / hex-encoded exfiltration subdomains.
        """
        if not domain:
            return None

        dom_lower = domain.lower().rstrip(".")
        if dom_lower.startswith("_"):
            return None
        if any(dom_lower == s or dom_lower.endswith("." + s) for s in self.TRUSTED_DOMAIN_SUFFIXES):
            return None

        suspicious_tlds = {".xyz", ".top", ".club", ".work", ".click", ".gq", ".tk", ".ml", ".cf", ".ga"}
        if any(dom_lower.endswith(tld) for tld in suspicious_tlds):
            return MLThreat(
                type="SUSPICIOUS_DNS",
                severity=ThreatSeverity.MEDIUM,
                confidence=0.65,
                description=f"Query to potentially suspicious high-abuse TLD domain: {domain}",
                src_ip=src_ip,
            )

        labels = dom_lower.split(".")
        first_label = labels[0] if labels else ""
        if len(first_label) > 30:
            return MLThreat(
                type="SUSPICIOUS_DNS",
                severity=ThreatSeverity.HIGH if len(first_label) > 45 else ThreatSeverity.MEDIUM,
                confidence=0.75,
                description=f"Unusually long DNS subdomain ({len(first_label)} chars — potential DNS tunneling): {domain}",
                src_ip=src_ip,
            )

        # DGA / Base32 / Hex-Encoded Entropy Check on non-trusted subdomain label
        if len(first_label) >= 16:
            entropy = _shannon_entropy(first_label)
            digit_ratio = sum(1 for c in first_label if c.isdigit()) / float(len(first_label))
            if entropy >= 3.85 or (len(first_label) >= 18 and digit_ratio >= 0.45):
                return MLThreat(
                    type="SUSPICIOUS_DNS",
                    severity=ThreatSeverity.MEDIUM,
                    confidence=0.70,
                    description=(
                        f"High-entropy DNS query (entropy={entropy:.2f} bits, digits={digit_ratio*100:.0f}% "
                        f"— potential DGA or encoded DNS tunnel): {domain}"
                    ),
                    src_ip=src_ip,
                )

        return None

    def detect(
        self,
        packet: Any,
        src_ip: str,
        dst_ip: str,
        is_simulated: bool = False,
    ) -> List[MLThreat]:
        dst_port = None
        src_port = None
        is_syn = False
        is_tcp_lro = False
        pkt_len = len(packet)

        if TCP in packet:
            dst_port = int(packet[TCP].dport)
            src_port = int(packet[TCP].sport)
            flags_str = str(packet[TCP].flags)
            is_syn = (flags_str == "S")
            # Identify NIC-coalesced TCP LRO/TSO segments on established streams
            if (
                pkt_len > 1522
                and "A" in flags_str
                and "S" not in flags_str
            ):
                is_tcp_lro = True
        elif UDP in packet:
            dst_port = int(packet[UDP].dport)
            src_port = int(packet[UDP].sport)
            # Identify NIC-coalesced UDP/QUIC USO/UFO segments on web/media ports
            if pkt_len > 1522 and (src_port in self.LRO_WEB_PORTS or dst_port in self.LRO_WEB_PORTS):
                is_tcp_lro = True

        dns_domain = None
        if DNS in packet and DNSQR in packet:
            try:
                raw_q = packet[DNSQR].qname
                dns_domain = (
                    raw_q.decode("utf-8", errors="ignore").rstrip(".")
                    if isinstance(raw_q, bytes)
                    else str(raw_q).rstrip(".")
                )
            except Exception:
                dns_domain = None

        timestamp = time.time()

        with self.lock:
            return self._run_detectors(
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                packet_size=pkt_len,
                timestamp=timestamp,
                is_syn=is_syn,
                dns_domain=dns_domain,
                is_simulated=is_simulated,
                is_tcp_lro=is_tcp_lro,
            )

    def _run_detectors(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: Optional[int],
        packet_size: int,
        timestamp: float,
        is_syn: bool = False,
        dns_domain: Optional[str] = None,
        is_simulated: bool = False,
        is_tcp_lro: bool = False,
    ) -> List[MLThreat]:
        threats: List[MLThreat] = []

        # 1. Port scan detection (TCP SYN packets)
        if dst_port and is_syn:
            threat = self.detect_port_scan(src_ip, dst_ip, dst_port)
            if threat:
                threats.append(threat)

        # 2. Brute force detection
        if is_syn and dst_port in self.AUTH_PORTS:
            threat = self.detect_brute_force(src_ip, dst_ip, dst_port)
            if threat:
                threats.append(threat)

        # 3. Traffic anomaly (Z-score based, LRO-filtered & simulation-isolated)
        threat = self.detect_traffic_anomaly_zscore(
            src_ip,
            packet_size,
            timestamp,
            is_simulated=is_simulated,
            is_tcp_lro=is_tcp_lro,
        )
        if threat:
            threats.append(threat)

        # 4. Connection rate / SYN flood anomaly (source & destination aware)
        if is_syn:
            threat = self.detect_connection_rate_anomaly(src_ip, timestamp, dst_ip=dst_ip)
            if threat:
                threats.append(threat)

        # 5. Suspicious port access
        if dst_port and is_syn:
            threat = self.detect_suspicious_port_access(dst_port, src_ip, dst_ip)
            if threat:
                threats.append(threat)

        # 6. Outbound data exfiltration pattern
        threat = self.detect_data_exfiltration_pattern(
            src_ip,
            packet_size,
            timestamp,
            dst_ip=dst_ip,
            is_tcp_lro=is_tcp_lro,
        )
        if threat:
            threats.append(threat)

        # 7. DNS tunneling / DGA / high-risk TLD domain
        if dns_domain:
            threat = self.detect_dns_tunneling(dns_domain, src_ip)
            if threat:
                threats.append(threat)

        # Apply per-host/per-rule alert cooldown for noisy behavioral heuristics
        if threats:
            now_cd = time.time()
            filtered: List[MLThreat] = []
            for t in threats:
                if t.type in ("TRAFFIC_ANOMALY", "SUSPICIOUS_DNS", "POTENTIAL_EXFILTRATION"):
                    cd_key = (src_ip, t.type)
                    if (now_cd - self.state_alert_cooldown.get(cd_key, 0.0)) < self.ALERT_COOLDOWN_SEC:
                        continue
                    self.state_alert_cooldown[cd_key] = now_cd
                    self._trim_dict(self.state_alert_cooldown, self.MAX_TRACKED_HOSTS)
                filtered.append(t)
            threats = filtered

        return threats

    def get_detection_summary(self) -> Dict[str, Any]:
        with self.lock:
            total_scans = sum(len(v["ports"]) for v in self.state_port_scan.values())
            return {
                "port_scan_pairs": len(self.state_port_scan),
                "total_ports_scanned": total_scans,
                "brute_force_sources": len(self.state_brute_force),
                "tracked_ips": len(self.baseline_avg_packet_size),
                "learning_complete": all(
                    std > 0 for std in self.baseline_std_packet_size.values()
                ),
            }
