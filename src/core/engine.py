"""
Home-NIDS v3.1 - Unified Packet Capture & Analysis Engine
=========================================================
Combines:
- v1 Device Profiling, Hot-Reload, and Persistent Cumulative Bandwidth Accounting
- v1/v3.1 Rule-Based Threat Detection (TCP/UDP Port Scan, UDP Flood, Surge, Access Violation, L2 ARP Spoofing)
- v1 DNS Monitoring (dns.py)
- v2/v3.1 Statistical Behavioral Threat Detection (ml_detector.py with LRO filter & simulation isolation)
- v2/v3.1 Deep Packet Protocol Analysis for HTTP, FTP, DNS with Credential Redaction (protocol_analyzer.py)
- v2/v3.1 Traffic Anomaly Detection (traffic_anomaly.py)
- v2 IP Geolocation & Global Cloud Service Tracking (ip_geolocation.py)
"""

from collections import defaultdict
from datetime import datetime
import os
import sys
import threading
import time
import traceback
from typing import Any, Dict, List, Optional, Tuple

root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

LOGS_DIR = os.path.join(root_dir, "logs")
os.makedirs(LOGS_DIR, exist_ok=True)
SYSTEM_LOG_FILE = os.path.join(LOGS_DIR, "system.log")
STDOUT_LOG_FILE = os.path.join(LOGS_DIR, "engine_stdout.log")
PID_FILE = os.path.join(LOGS_DIR, "engine.pid")
STOP_FILE = os.path.join(LOGS_DIR, "engine.stop")


class _TeeLogger:
    """Writes stdout to both console and logs/engine_stdout.log for GUI tailing."""
    def __init__(self, stream, logfile_path):
        self._stream = stream
        self._logfile_path = logfile_path

    def write(self, data):
        try:
            self._stream.write(data)
            self._stream.flush()
        except Exception:
            pass
        try:
            with open(self._logfile_path, "a", encoding="utf-8") as f:
                f.write(data)
        except Exception:
            pass

    def flush(self):
        try:
            self._stream.flush()
        except Exception:
            pass


from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    Ether,
    IP,
    IPv6,
    Raw,
    TCP,
    UDP,
    conf,
    sniff,
)

from src.core.detection import ACCESS_VIOLATION_PORTS, detect_threats, get_active_policy
from src.core.dns import process_dns_packet
from src.core.ip_geolocation import IPGeolocationService
from src.core.ml_detector import MLThreatDetector
from src.core.protocol_analyzer import ProtocolAnalyzer
from src.core.threat_intel import get_threat_intel
from src.core.traffic import (
    bytes_to_gb,
    bytes_to_mb,
    print_traffic,
    record_download,
    record_local_traffic,
    record_upload,
)
from src.core.traffic_anomaly import TrafficAnomalyDetector
from src.models.devices import (
    find_device,
    initialize_device,
    load_devices,
    reload_devices_if_changed,
    save_devices,
)
from src.models.storage import (
    flush_pending_bandwidth,
    load_alerts,
    load_bandwidth_data,
    log_security_event,
    save_bandwidth_data,
    save_dns_data,
    save_engine_stats,
    save_protocol_event,
)

_active_engine: Optional["NIDSEngine"] = None


class NIDSEngine:
    """Unified Home-NIDS v3.1 Network Intrusion Detection System Engine."""

    MAX_UNIQUE_IPS = 1000
    LRO_WEB_PORTS = {80, 443, 8080, 8443}

    def __init__(self, config_path: str = None, simulation_mode: bool = False):
        self.config_path = config_path or os.path.join(
            root_dir, "config", "devices.json"
        )
        self.simulation_mode = bool(simulation_mode)

        # Core v1 state hydrated from existing bandwidth.json so cumulative counters survive restarts
        self.device_config = load_devices(self.config_path)
        self.devices: Dict[str, Dict[str, Any]] = self._hydrate_bandwidth_state()

        # v2/v3.1 Enhanced Components
        self.ml_detector = MLThreatDetector()
        self.protocol_analyzer = ProtocolAnalyzer()
        self.traffic_anomaly = TrafficAnomalyDetector()
        self.ip_geo = IPGeolocationService()
        self.device_geolocation: Dict[str, Dict[str, Any]] = {}

        # Bounded statistics tracking (uses a set capped at MAX_UNIQUE_IPS)
        self.stats: Dict[str, Any] = {
            "packets_captured": 0,
            "bytes_total": 0,
            "threats_detected": 0,
            "anomalies_detected": 0,
            "dns_queries": 0,
            "http_requests": 0,
            "ftp_connections": 0,
            "unique_ips_seen": set(),
            "protocol_counts": defaultdict(int),
            "service_counts": defaultdict(int),
            "start_time": time.time(),
            "uptime_seconds": 0,
        }

        self.is_running = False
        self.sniff_thread: Optional[threading.Thread] = None
        self._last_persist_time = 0.0
        self.protocol_sessions: Dict[str, Dict] = {}

    def _hydrate_bandwidth_state(self) -> Dict[str, Dict[str, Any]]:
        """Restore cumulative per-device bandwidth counters from disk across engine restarts."""
        hydrated: Dict[str, Dict[str, Any]] = {}
        try:
            saved = load_bandwidth_data()
            if not isinstance(saved, dict):
                return hydrated
            now_iso = datetime.now().isoformat(timespec="seconds")
            for config_mac, entry in saved.items():
                if not isinstance(entry, dict):
                    continue
                cfg_info = self.device_config.get(config_mac, {}) if isinstance(self.device_config, dict) else {}
                hydrated[config_mac] = {
                    "mac": entry.get("mac", config_mac),
                    "configured_mac": config_mac,
                    "ip": entry.get("ip", cfg_info.get("ip", "")),
                    "name": cfg_info.get("name") or entry.get("name", config_mac),
                    "type": cfg_info.get("type") or entry.get("type", "Network Device"),
                    "packets": int(entry.get("packets", 0)),
                    "upload_bytes": int(entry.get("upload_bytes", 0)),
                    "download_bytes": int(entry.get("download_bytes", 0)),
                    "local_bytes": int(entry.get("local_bytes", 0)),
                    "total_bytes": int(entry.get("total_bytes", 0)),
                    "first_seen": entry.get("first_seen") or now_iso,
                    "last_seen": entry.get("last_seen") or now_iso,
                }
        except Exception:
            pass
        return hydrated

    def load_devices(self) -> Dict[str, Dict]:
        self.device_config = load_devices(self.config_path)
        return self.device_config

    def save_devices(self):
        save_devices(self.device_config, self.config_path)

    def get_device_info(
        self,
        src_mac: str,
        src_ip: Optional[str] = None,
        dst_mac: str = "00:00:00:00:00:00",
        dst_ip: Optional[str] = None,
    ) -> Tuple[Optional[str], Optional[Dict], Optional[str], Optional[Dict]]:
        s_mac, src_info = find_device(self.device_config, src_mac, src_ip)
        d_mac, dst_info = find_device(self.device_config, dst_mac, dst_ip)
        return s_mac, src_info, d_mac, dst_info

    def get_ip_geolocation(self, ip: str) -> Optional[Dict]:
        try:
            geo = self.ip_geo.get_location(ip)
            if geo:
                if len(self.device_geolocation) >= self.MAX_UNIQUE_IPS:
                    oldest = next(iter(self.device_geolocation))
                    self.device_geolocation.pop(oldest, None)
                self.device_geolocation[ip] = geo
                return geo
            return None
        except Exception as e:
            print(f"[GEO] Error looking up {ip}: {e}")
            return None

    def _track_unique_ip(self, ip: str):
        ips_set = self.stats["unique_ips_seen"]
        if ip not in ips_set:
            if len(ips_set) >= self.MAX_UNIQUE_IPS:
                # Evict an arbitrary item to keep set bounded
                try:
                    ips_set.pop()
                except KeyError:
                    pass
            ips_set.add(ip)

    def analyze_packet(self, packet: Any) -> Dict[str, Any]:
        """Perform unified v1 + v2 + v3.1 analysis on a captured packet."""
        now = time.time()
        self.device_config = reload_devices_if_changed(self.device_config, self.config_path)

        result: Dict[str, Any] = {
            "timestamp": now,
            "summary": str(packet.summary()),
            "analysis": {},
        }

        # Layer-2 ARP Spoofing & Gateway Impersonation Detection
        if ARP in packet:
            self.stats["protocol_counts"]["ARP"] += 1
            try:
                detect_threats(packet, self.device_config, is_simulated=self.simulation_mode)
            except Exception:
                pass
            if IP not in packet and IPv6 not in packet:
                return result

        if Ether not in packet and not (IP in packet or IPv6 in packet):
            return result

        if Ether in packet:
            source_mac = (packet[Ether].src or "00:00:00:00:00:00").lower()
            destination_mac = (packet[Ether].dst or "00:00:00:00:00:00").lower()
        else:
            source_mac = "00:00:00:00:00:00"
            destination_mac = "00:00:00:00:00:00"

        result["analysis"]["mac_src"] = source_mac
        result["analysis"]["mac_dst"] = destination_mac

        src_ip = None
        dst_ip = None

        if IP in packet:
            src_ip = str(packet[IP].src)
            dst_ip = str(packet[IP].dst)
            result["analysis"]["protocol"] = "IPv4"
        elif IPv6 in packet:
            src_ip = str(packet[IPv6].src)
            dst_ip = str(packet[IPv6].dst)
            result["analysis"]["protocol"] = "IPv6"
        else:
            return result

        result["analysis"]["src_ip"] = src_ip
        result["analysis"]["dst_ip"] = dst_ip

        self._track_unique_ip(src_ip)
        self._track_unique_ip(dst_ip)
        src_geo = self.get_ip_geolocation(src_ip)
        dst_geo = self.get_ip_geolocation(dst_ip)
        result["analysis"]["geolocation"] = {
            "src": src_geo,
            "dst": dst_geo,
        }
        for geo_item in (src_geo, dst_geo):
            if geo_item and not geo_item.get("is_private"):
                svc = geo_item.get("service")
                if svc and svc != "External Public IP":
                    self.stats["service_counts"][svc] += 1

        # Correlate DNS A/AAAA responses with Global Cloud Services
        if DNS in packet and packet[DNS].qr == 1 and DNSQR in packet:
            try:
                qname_raw = packet[DNSQR].qname
                qname = (
                    qname_raw.decode("utf-8", errors="ignore").rstrip(".")
                    if isinstance(qname_raw, bytes)
                    else str(qname_raw).rstrip(".")
                )
                resolved_ips = []
                an = packet[DNS].an
                while an is not None and isinstance(an, DNSRR):
                    if an.type in (1, 28) and an.rdata:
                        resolved_ips.append(str(an.rdata))
                    an = an.payload if isinstance(an.payload, DNSRR) else None
                if qname and resolved_ips:
                    self.ip_geo.record_dns_resolution(qname, resolved_ips)
            except Exception:
                pass

        packet_length = len(packet)
        result["analysis"]["packet_size"] = packet_length
        self.stats["bytes_total"] += packet_length

        # Identify NIC-coalesced TCP LRO/TSO or UDP/QUIC USO segments
        is_tcp_lro = False
        dst_port = None
        if TCP in packet:
            dst_port = int(packet[TCP].dport)
            src_port = int(packet[TCP].sport)
            flags_str = str(packet[TCP].flags)
            if packet_length > 1522 and "A" in flags_str and "S" not in flags_str:
                is_tcp_lro = True
        elif UDP in packet:
            dst_port = int(packet[UDP].dport)
            src_port = int(packet[UDP].sport)
            if packet_length > 1522 and (src_port in self.LRO_WEB_PORTS or dst_port in self.LRO_WEB_PORTS):
                is_tcp_lro = True

        # ========================================================
        # 1. RULE-BASED THREAT DETECTION (detection.py)
        # ========================================================
        try:
            detect_threats(packet, self.device_config, is_simulated=self.simulation_mode)
        except Exception:
            with open(SYSTEM_LOG_FILE, "a", encoding="utf-8") as log_file:
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                log_file.write(f"[{timestamp}] ERROR in detect_threats:\n")
                log_file.write(traceback.format_exc())
                log_file.write("-" * 40 + "\n")

        # ========================================================
        # 2. TRAFFIC ANOMALY DETECTION (traffic_anomaly.py)
        # ========================================================
        anomaly_score = self.traffic_anomaly.analyze_packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            packet_size=packet_length,
            timestamp=now,
            is_simulated=self.simulation_mode,
            is_tcp_lro=is_tcp_lro,
        )
        if anomaly_score["is_anomalous"]:
            self.stats["anomalies_detected"] += 1
            result["analysis"]["anomaly"] = {
                "score": anomaly_score["score"],
                "reason": anomaly_score.get("reason", "Unknown pattern detected"),
                "severity": anomaly_score.get("severity", "medium"),
            }
            if not anomaly_score.get("alert_suppressed", False):
                pkt_proto = "TCP" if TCP in packet else ("UDP" if UDP in packet else result["analysis"].get("protocol", "IP"))
                anom_sev = str(anomaly_score.get("severity", "MEDIUM")).upper()
                log_security_event({
                    "timestamp": datetime.now().isoformat(),
                    "alert_type": "TRAFFIC_ANOMALY_BASELINE",
                    "severity": anom_sev,
                    "is_simulated": self.simulation_mode,
                    "classification": "SIMULATED_EVENT" if self.simulation_mode else ("CONFIRMED_THREAT" if anom_sev in ("CRITICAL", "HIGH") else "SUSPICIOUS_ACTIVITY"),
                    "protocol": pkt_proto,
                    "source_module": "Traffic Anomaly",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "confidence": anomaly_score["score"],
                    "details": anomaly_score.get("reason", "Baseline deviation"),
                })
                self.stats["threats_detected"] += 1

        # ========================================================
        # 3. STATISTICAL BEHAVIORAL THREAT DETECTION (ml_detector.py)
        # ========================================================
        try:
            ml_threats = self.ml_detector.detect(
                packet,
                src_ip,
                dst_ip,
                is_simulated=self.simulation_mode,
            )
            if ml_threats:
                result["analysis"]["ml_threats"] = [
                    t.to_dict() if hasattr(t, "to_dict") else dict(t)
                    for t in ml_threats
                ]
                for threat in ml_threats:
                    t_dict = threat.to_dict() if hasattr(threat, "to_dict") else dict(threat)
                    ml_type = t_dict.get("type", "UNKNOWN")
                    # Avoid duplicate alerts where Rule Engine (detection.py) already logs PORT_SCAN or ACCESS_VIOLATION
                    if ml_type == "PORT_SCAN":
                        continue
                    active_av_ports = set(get_active_policy().get("access_violation_ports", ACCESS_VIOLATION_PORTS))
                    if ml_type == "BRUTE_FORCE" and dst_port in active_av_ports:
                        continue
                    pkt_proto = "DNS" if DNS in packet else ("TCP" if TCP in packet else ("UDP" if UDP in packet else "IP"))
                    ml_sev = str(t_dict.get("severity", "MEDIUM")).upper()
                    event = {
                        "timestamp": datetime.now().isoformat(),
                        "alert_type": f"ML_{ml_type}",
                        "severity": ml_sev,
                        "is_simulated": self.simulation_mode,
                        "classification": "SIMULATED_EVENT" if self.simulation_mode else ("CONFIRMED_THREAT" if ml_sev in ("CRITICAL", "HIGH") else "SUSPICIOUS_ACTIVITY"),
                        "protocol": pkt_proto,
                        "source_module": "ML Detector",
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "confidence": t_dict.get("confidence", 0),
                        "details": t_dict.get("description", ""),
                    }
                    log_security_event(event)
                    self.stats["threats_detected"] += 1
        except Exception:
            with open(SYSTEM_LOG_FILE, "a", encoding="utf-8") as log_file:
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                log_file.write(f"[{timestamp}] ERROR in ml_detector:\n")
                log_file.write(traceback.format_exc())
                log_file.write("-" * 40 + "\n")

        # ========================================================
        # 4. PROTOCOL ANALYSIS (protocol_analyzer.py)
        # ========================================================
        protocol_info = self.protocol_analyzer.analyze_packet(packet, src_ip, dst_ip)
        ja3_hash = None
        tls_sni = None
        if protocol_info:
            proto_dict = protocol_info.to_dict() if hasattr(protocol_info, "to_dict") else dict(protocol_info)
            result["analysis"]["protocol_details"] = proto_dict
            proto_type = str(proto_dict.get("type", "UNKNOWN")).upper()
            self.stats["protocol_counts"][proto_type] += 1

            if proto_dict.get("http"):
                self.stats["http_requests"] += 1
                save_protocol_event(proto_dict)
            elif proto_dict.get("ftp"):
                self.stats["ftp_connections"] += 1
                save_protocol_event(proto_dict)
            elif proto_dict.get("tls"):
                ja3_hash = proto_dict["tls"].get("ja3_hash")
                tls_sni = proto_dict["tls"].get("sni")
                save_protocol_event(proto_dict)

            for susp in proto_dict.get("suspicious_alerts", []):
                log_security_event({
                    "timestamp": datetime.now().isoformat(),
                    "alert_type": "HTTP_ATTACK_SIGNATURE",
                    "severity": "HIGH",
                    "is_simulated": self.simulation_mode,
                    "classification": "SIMULATED_EVENT" if self.simulation_mode else "CONFIRMED_THREAT",
                    "protocol": proto_type,
                    "source_module": "Protocol DPI",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "confidence": 0.85,
                    "details": susp,
                })
                self.stats["threats_detected"] += 1

        # ========================================================
        # 5. DNS MONITORING (dns.py)
        # ========================================================
        dns_record = process_dns_packet(
            packet,
            source_mac,
            src_ip,
            dst_ip,
            find_device,
            self.device_config,
        )

        if dns_record is not None:
            save_dns_data(dns_record)
            self.stats["dns_queries"] += 1
            result["analysis"]["dns"] = dns_record
            if not os.environ.get("HOME_NIDS_QUIET"):
                print(
                    f"[DNS] "
                    f"{dns_record['device']} | "
                    f"{src_ip} | "
                    f"{dns_record['domain']}"
                )

        # ========================================================
        # 5b. THREAT INTELLIGENCE & REPUTATION ENGINE (threat_intel.py)
        # ========================================================
        try:
            dns_dom = dns_record["domain"] if dns_record else None
            ti_match = get_threat_intel().check_packet_indicators(
                src_ip,
                dst_ip,
                dns_domain=dns_dom,
                ja3_hash=ja3_hash,
            )
            if ti_match:
                result["analysis"]["threat_intel"] = ti_match
                ti_sev = str(ti_match.get("severity", "HIGH")).upper()
                pkt_proto = "DNS" if dns_dom else ("TLS" if ja3_hash else ("TCP" if TCP in packet else ("UDP" if UDP in packet else "IP")))
                ti_event: Dict[str, Any] = {
                    "timestamp": datetime.now().isoformat(),
                    "alert_type": "THREAT_INTEL_MATCH",
                    "severity": ti_sev,
                    "is_simulated": self.simulation_mode,
                    "classification": "SIMULATED_EVENT" if self.simulation_mode else "CONFIRMED_THREAT",
                    "protocol": pkt_proto,
                    "source_module": f"Threat Intel ({ti_match.get('source', 'Feed')})",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "confidence": float(ti_match.get("confidence", 0.92)),
                    "indicator": ti_match.get("indicator", ""),
                    "feed_source": ti_match.get("source", ""),
                    "details": (
                        f"[{ti_match.get('source')}] {ti_match.get('category')}: "
                        f"{ti_match.get('description')} (Matched {ti_match.get('indicator_type')}: {ti_match.get('indicator')})"
                    ),
                }
                if ja3_hash:
                    ti_event["ja3_hash"] = ja3_hash
                if tls_sni:
                    ti_event["tls_sni"] = tls_sni
                log_security_event(ti_event)
                self.stats["threats_detected"] += 1
        except Exception:
            pass

        # ========================================================
        # 6. DEVICE IDENTIFICATION & TRAFFIC ACCOUNTING (traffic.py)
        # ========================================================
        source_config_mac, source_info, destination_config_mac, destination_info = self.get_device_info(
            source_mac, src_ip, destination_mac, dst_ip
        )

        if source_info is not None and destination_info is not None:
            if source_config_mac not in self.devices:
                initialize_device(
                    self.devices,
                    source_config_mac,
                    source_mac,
                    src_ip,
                    source_info,
                )
            source_device = self.devices[source_config_mac]
            source_device["ip"] = src_ip
            record_local_traffic(source_device, packet_length)

            if destination_config_mac != source_config_mac:
                if destination_config_mac not in self.devices:
                    initialize_device(
                        self.devices,
                        destination_config_mac,
                        destination_mac,
                        dst_ip,
                        destination_info,
                    )
                destination_device = self.devices[destination_config_mac]
                destination_device["ip"] = dst_ip
                record_local_traffic(destination_device, packet_length)

            save_bandwidth_data(self.devices, bytes_to_mb, bytes_to_gb)
            if not os.environ.get("HOME_NIDS_QUIET"):
                print_traffic(source_device, "LOCAL", packet_length)
            return result

        if source_info is not None:
            if source_config_mac not in self.devices:
                initialize_device(
                    self.devices,
                    source_config_mac,
                    source_mac,
                    src_ip,
                    source_info,
                )
            device = self.devices[source_config_mac]
            device["ip"] = src_ip
            record_upload(device, packet_length)
            save_bandwidth_data(self.devices, bytes_to_mb, bytes_to_gb)
            if not os.environ.get("HOME_NIDS_QUIET"):
                print_traffic(device, "UPLOAD", packet_length)
            return result

        if destination_info is not None:
            if destination_config_mac not in self.devices:
                initialize_device(
                    self.devices,
                    destination_config_mac,
                    destination_mac,
                    dst_ip,
                    destination_info,
                )
            device = self.devices[destination_config_mac]
            device["ip"] = dst_ip
            record_download(device, packet_length)
            save_bandwidth_data(self.devices, bytes_to_mb, bytes_to_gb)
            if not os.environ.get("HOME_NIDS_QUIET"):
                print_traffic(device, "DOWNLOAD", packet_length)

        return result

    def flush_persistence(self):
        """Persist current bandwidth and engine statistics to disk (isolating real baselines from simulation)."""
        if self.devices:
            save_bandwidth_data(self.devices, bytes_to_mb, bytes_to_gb, force=True)
        flush_pending_bandwidth()
        stats_payload = dict(self.stats)
        stats_payload["protocol_counts"] = dict(self.stats["protocol_counts"])
        stats_payload["service_counts"] = dict(self.stats["service_counts"])
        stats_payload["timeseries"] = self.traffic_anomaly.get_timeseries(60)
        save_engine_stats(stats_payload)
        if not self.simulation_mode:
            self.ml_detector.save_baselines(force=True, is_simulated=False)
            self.traffic_anomaly.save_baselines(force=True, is_simulated=False)
        self._last_persist_time = time.time()

    def process_packet(self, packet: Any):
        if not self.stats["start_time"]:
            self.stats["start_time"] = time.time()
        self.stats["uptime_seconds"] = int(time.time() - self.stats["start_time"])

        analysis = self.analyze_packet(packet)
        self.stats["packets_captured"] += 1

        now = time.time()
        if self.stats["packets_captured"] <= 5 or (now - self._last_persist_time) >= 1.0:
            self.flush_persistence()

        return analysis

    def stop(self):
        self.is_running = False
        self.flush_persistence()


def _watch_stop_signal():
    while True:
        if os.path.exists(STOP_FILE):
            if _active_engine is not None:
                _active_engine.flush_persistence()
            else:
                flush_pending_bandwidth()
            try:
                os.remove(STOP_FILE)
            except OSError:
                pass
            try:
                if os.path.exists(PID_FILE):
                    os.remove(PID_FILE)
            except OSError:
                pass
            print("[SYSTEM] Stop signal received. Shutting down Home-NIDS v3.1.")
            os._exit(0)
        time.sleep(0.4)


def start_engine(config_path: str = None, quiet: bool = False):
    global _active_engine
    conf.verb = 0
    if quiet:
        os.environ["HOME_NIDS_QUIET"] = "1"

    if os.path.exists(STOP_FILE):
        try:
            os.remove(STOP_FILE)
        except OSError:
            pass

    with open(PID_FILE, "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))

    sys.stdout = _TeeLogger(sys.stdout, STDOUT_LOG_FILE)

    print("=" * 75)
    print("                    HOME-NIDS v3.1 - Unified Edition")
    print("=" * 75)

    engine = NIDSEngine(config_path)
    _active_engine = engine
    engine.is_running = True

    device_config = engine.load_devices()
    device_items = list(device_config.values()) if isinstance(device_config, dict) else list(device_config)
    print(f"Registered Devices: {len(device_items)}")

    threading.Thread(target=_watch_stop_signal, daemon=True).start()

    try:
        sniff(
            prn=lambda pkt: engine.process_packet(pkt),
            store=False,
            stop_filter=lambda _: not engine.is_running or os.path.exists(STOP_FILE),
            iface=None,
        )
    except KeyboardInterrupt:
        print("\nEngine stopped by user.")
    finally:
        engine.stop()
        if os.path.exists(PID_FILE):
            try:
                os.remove(PID_FILE)
            except OSError:
                pass


def stop_engine():
    global _active_engine
    if _active_engine is not None:
        _active_engine.stop()
    else:
        flush_pending_bandwidth()


if __name__ == "__main__":
    start_engine()
