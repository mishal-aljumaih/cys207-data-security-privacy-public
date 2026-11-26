"""
Home-NIDS v3.1 - Deterministic Rule-Based Threat Detection Engine
=================================================================
Implements:
1. Dynamic policy threshold hot-reloading from `config/app_config.json`
2. TCP SYN Port Scan detection (including unregistered LAN endpoints)
3. UDP Port Scan detection (`UDP_PORT_SCAN`)
4. Volumetric Traffic Surge detection (`TRAFFIC_SURGE`)
5. Dedicated UDP Flood detection (`UDP_FLOOD`)
6. Management Port Access Violation / SYN Burst detection (`ACCESS_VIOLATION`)
7. Layer-2 ARP Spoofing, Gateway MAC Impersonation & IP/MAC Conflict detection (`ARP_SPOOFING`)
8. Strict memory bounds (`MAX_STATE_ENTRIES = 500`) on all sliding-window state maps
"""

import ipaddress
import json
import os
import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional, Tuple

from scapy.all import ARP, Ether, IP, IPv6, TCP, UDP

from src.models.devices import find_device
from src.models.storage import log_security_event

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
APP_CONFIG_FILE = os.path.join(PROJECT_ROOT, "config", "app_config.json")
DISCOVERY_STATE_FILE = os.path.join(PROJECT_ROOT, "data", "discovery_state.json")
ROUTER_CONFIG_FILE = os.path.join(PROJECT_ROOT, "config", "router_config.json")

# Default fallback constants (overridden dynamically by config/app_config.json)
TIME_WINDOW_SEC = 10
PORT_SCAN_WINDOW = 10
PORT_SCAN_THRESHOLD = 10
SURGE_BYTES_THRESHOLD = 50 * 1024 * 1024  # 50 MB in 10s
DEFAULT_ACCESS_VIOLATION_PORTS = (22, 23, 80, 8080, 445, 3389)
ACCESS_VIOLATION_PORTS = set(DEFAULT_ACCESS_VIOLATION_PORTS)
ACCESS_VIOLATION_THRESHOLD = 15
UDP_FLOOD_WINDOW_SEC = 5
UDP_FLOOD_PACKET_THRESHOLD = 250  # 250 UDP pkts within 5s (50 pkt/s sustained to single target)
MAX_STATE_ENTRIES = 500

# State dictionaries for sliding time windows
state_port_scan: Dict[Tuple[str, str], Dict[str, Any]] = {}
state_udp_port_scan: Dict[Tuple[str, str], Dict[str, Any]] = {}
state_traffic_surge: Dict[str, Dict[str, Any]] = {}
state_access_violation: Dict[str, Dict[str, Any]] = {}
state_udp_flood: Dict[Tuple[str, str], Dict[str, Any]] = {}
state_arp_table: Dict[str, Dict[str, Any]] = {}
_state_lock = threading.Lock()

# Hot-reloaded policy cache
_policy_cache: Dict[str, Any] = {}
_policy_mtime: float = -1.0


def get_active_policy() -> Dict[str, Any]:
    """
    Hot-reload detection thresholds from config/app_config.json whenever the file changes on disk.
    Ensures UI policy changes in System & Router immediately control packet detection.
    """
    global _policy_cache, _policy_mtime
    defaults = {
        "port_scan_threshold": PORT_SCAN_THRESHOLD,
        "port_scan_window_sec": PORT_SCAN_WINDOW,
        "traffic_surge_mb": 50,
        "access_violation_threshold": ACCESS_VIOLATION_THRESHOLD,
        "udp_flood_packets_5s": UDP_FLOOD_PACKET_THRESHOLD,
        "access_violation_ports": list(DEFAULT_ACCESS_VIOLATION_PORTS),
    }
    try:
        mtime = os.path.getmtime(APP_CONFIG_FILE) if os.path.exists(APP_CONFIG_FILE) else 0.0
    except OSError:
        mtime = 0.0

    if not _policy_cache or mtime != _policy_mtime:
        loaded = {}
        if os.path.exists(APP_CONFIG_FILE):
            try:
                with open(APP_CONFIG_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        loaded = data
            except Exception:
                loaded = {}
        merged = dict(defaults)
        for k in defaults:
            if k == "access_violation_ports":
                if isinstance(loaded.get(k), (list, tuple, set)):
                    parsed_ports = []
                    for p in loaded[k]:
                        try:
                            pi = int(p)
                            if 1 <= pi <= 65535:
                                parsed_ports.append(pi)
                        except (ValueError, TypeError):
                            pass
                    if parsed_ports:
                        merged[k] = parsed_ports
                continue
            if k in loaded:
                try:
                    merged[k] = int(loaded[k])
                except (ValueError, TypeError):
                    pass
        _policy_cache = merged
        _policy_mtime = mtime

    return dict(_policy_cache)


def _is_local_or_private_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
        return bool(addr.is_private or addr.is_loopback or addr.is_link_local)
    except ValueError:
        return False


def _is_multicast_or_broadcast_ip(ip_str: str) -> bool:
    if not ip_str:
        return True
    if ip_str.endswith(".255") or ip_str == "255.255.255.255":
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
        return bool(addr.is_multicast or addr.is_unspecified)
    except ValueError:
        return False


def _resolve_target_device_name(device_config: Dict[str, Any], dst_ip: str) -> Optional[str]:
    """
    Resolve target device name for registered assets OR unregistered local LAN endpoints.
    Returns None only if dst_ip is an external public IP not in device_config.
    """
    _mac, device_info = find_device(device_config, ip=dst_ip)
    if device_info and device_info.get("name"):
        return str(device_info["name"])

    # If dst_ip is explicitly in device_config but disabled, respect disabled flag
    if isinstance(device_config, dict):
        for info in device_config.values():
            if isinstance(info, dict) and info.get("ip") == dst_ip and not info.get("enabled", True):
                return None

    if _is_local_or_private_ip(dst_ip) and not _is_multicast_or_broadcast_ip(dst_ip):
        return f"Unregistered-LAN-Host ({dst_ip})"
    return None


def _enforce_dict_bound(state_dict: Dict[Any, Any], max_size: int = MAX_STATE_ENTRIES):
    # evict the oldest tracked entry so memory doesn't grow forever during a flood
    while len(state_dict) > max_size:
        oldest_key = next(iter(state_dict))
        state_dict.pop(oldest_key, None)


def clean_old_records(state_dict: Dict[Any, Any], current_time: float, window: float = TIME_WINDOW_SEC):
    """Remove expired entries and enforce memory bounds. Caller must hold _state_lock."""
    for key, data in list(state_dict.items()):
        if "samples" in data:
            data["samples"] = [
                (ts, b) for ts, b in data.get("samples", [])
                if current_time - ts <= window
            ]
            data["timestamps"] = [ts for ts, _ in data["samples"]]
            data["bytes"] = sum(b for _, b in data["samples"])
            if not data["samples"]:
                del state_dict[key]
        elif "timestamps" in data:
            data["timestamps"] = [
                ts for ts in data.get("timestamps", [])
                if current_time - ts <= window
            ]
            data["count"] = len(data["timestamps"])
            if not data["timestamps"]:
                del state_dict[key]
        elif "first_seen" in data:
            if current_time - data["first_seen"] > window:
                del state_dict[key]
    _enforce_dict_bound(state_dict)


def _background_cleanup():
    now = time.time()
    policy = get_active_policy()
    scan_win = float(policy.get("port_scan_window_sec", PORT_SCAN_WINDOW))
    with _state_lock:
        clean_old_records(state_port_scan, now, scan_win)
        clean_old_records(state_udp_port_scan, now, scan_win)
        clean_old_records(state_traffic_surge, now, TIME_WINDOW_SEC)
        clean_old_records(state_access_violation, now, TIME_WINDOW_SEC)
        clean_old_records(state_udp_flood, now, UDP_FLOOD_WINDOW_SEC)
        _enforce_dict_bound(state_arp_table)

    t = threading.Timer(5.0, _background_cleanup)
    t.daemon = True
    t.start()


cleanup_thread = threading.Thread(target=_background_cleanup, daemon=True)
cleanup_thread.start()


def detect_arp_spoofing(
    packet: Any,
    device_config: Optional[Dict[str, Any]] = None,
    gateway_ip: Optional[str] = None,
    gateway_mac: Optional[str] = None,
    is_simulated: bool = False,
) -> Optional[Dict[str, Any]]:
    """
    Layer-2 ARP Spoofing, Gateway MAC Impersonation & IP/MAC Conflict Detector.
    Inspects actual ARP header bindings (psrc -> hwsrc) so L3 gateway routing never false-triggers.
    """
    if ARP not in packet:
        return None

    arp = packet[ARP]
    psrc = str(getattr(arp, "psrc", "") or "").strip()
    pdst = str(getattr(arp, "pdst", "") or "").strip()
    hwsrc = str(getattr(arp, "hwsrc", "") or "").strip().lower().replace("-", ":")
    op = int(getattr(arp, "op", 0) or 0)

    if not psrc or not hwsrc:
        return None
    if psrc in ("0.0.0.0", "127.0.0.1", "255.255.255.255") or hwsrc in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None

    now = time.time()
    cfg = device_config if isinstance(device_config, dict) else {}

    # Identify known gateway MAC/IP from arguments or registered gateway entry in device_config
    known_gw_ip = gateway_ip or ""
    known_gw_mac = (gateway_mac or "").lower().replace("-", ":")
    if not known_gw_ip or not known_gw_mac:
        for mac_k, info in cfg.items():
            if not isinstance(info, dict):
                continue
            ip_v = str(info.get("ip", ""))
            dtype = str(info.get("type", "")).lower()
            if ip_v == "127.0.0.1" or ip_v.startswith("127."):
                continue
            if ip_v.endswith(".1") or "router" in dtype or "gateway" in dtype:
                if not known_gw_ip:
                    known_gw_ip = ip_v
                if not known_gw_mac and mac_k != "00:00:00:00:00:00":
                    known_gw_mac = mac_k.lower()

    with _state_lock:
        # 1. Check Gateway MAC Impersonation (Critical MITM indicator)
        if known_gw_ip and known_gw_mac and psrc == known_gw_ip and hwsrc != known_gw_mac:
            prev_gw = state_arp_table.get(psrc, {})
            if now - prev_gw.get("last_alert_ts", 0.0) >= 10.0:
                state_arp_table[psrc] = {
                    "mac": known_gw_mac,
                    "first_seen": prev_gw.get("first_seen", now),
                    "last_seen": now,
                    "last_alert_ts": now,
                }
                event = {
                    "timestamp": datetime.now().isoformat(),
                    "alert_type": "ARP_SPOOFING",
                    "severity": "CRITICAL",
                    "classification": "SIMULATED_EVENT" if is_simulated else "CONFIRMED_THREAT",
                    "is_simulated": bool(is_simulated),
                    "protocol": "ARP",
                    "source_module": "Rule Engine (L2 ARP Guard)",
                    "src_ip": psrc,
                    "dst_ip": pdst or known_gw_ip,
                    "spoofed_mac": hwsrc,
                    "legitimate_mac": known_gw_mac,
                    "details": (
                        f"Gateway ARP impersonation detected: MAC {hwsrc} claimed gateway IP {psrc} "
                        f"(expected legitimate gateway MAC {known_gw_mac}, ARP op={op})"
                    ),
                }
                log_security_event(event)
                return event
            return None

        # 2. Check Registered Static Asset IP/MAC Conflict
        for reg_mac_raw, info in cfg.items():
            reg_mac = reg_mac_raw.lower()
            if reg_mac == "00:00:00:00:00:00" or not isinstance(info, dict) or not info.get("enabled", True):
                continue
            if info.get("ip") == psrc and hwsrc != reg_mac:
                prev = state_arp_table.get(psrc, {})
                if now - prev.get("last_alert_ts", 0.0) >= 10.0:
                    state_arp_table[psrc] = {
                        "mac": reg_mac,
                        "first_seen": prev.get("first_seen", now),
                        "last_seen": now,
                        "last_alert_ts": now,
                    }
                    event = {
                        "timestamp": datetime.now().isoformat(),
                        "alert_type": "ARP_SPOOFING",
                        "severity": "HIGH",
                        "classification": "SIMULATED_EVENT" if is_simulated else "CONFIRMED_THREAT",
                        "is_simulated": bool(is_simulated),
                        "protocol": "ARP",
                        "source_module": "Rule Engine (L2 ARP Guard)",
                        "src_ip": psrc,
                        "dst_ip": pdst or psrc,
                        "spoofed_mac": hwsrc,
                        "legitimate_mac": reg_mac,
                        "details": (
                            f"ARP IP/MAC conflict for registered asset '{info.get('name', psrc)}': "
                            f"MAC {hwsrc} claimed {psrc} (registered to {reg_mac})"
                        ),
                    }
                    log_security_event(event)
                    return event
                return None

        # 3. Dynamic ARP Binding Drift / Poisoning Check
        existing = state_arp_table.get(psrc)
        if existing is not None and existing["mac"] != hwsrc:
            if now - existing.get("last_alert_ts", 0.0) >= 10.0:
                old_mac = existing["mac"]
                existing["last_alert_ts"] = now
                existing["last_seen"] = now
                event = {
                    "timestamp": datetime.now().isoformat(),
                    "alert_type": "ARP_SPOOFING",
                    "severity": "HIGH",
                    "classification": "SIMULATED_EVENT" if is_simulated else "CONFIRMED_THREAT",
                    "is_simulated": bool(is_simulated),
                    "protocol": "ARP",
                    "source_module": "Rule Engine (L2 ARP Guard)",
                    "src_ip": psrc,
                    "dst_ip": pdst or psrc,
                    "spoofed_mac": hwsrc,
                    "legitimate_mac": old_mac,
                    "details": (
                        f"ARP binding change / spoofing detected for {psrc}: "
                        f"MAC changed from {old_mac} to {hwsrc} (ARP op={op})"
                    ),
                }
                log_security_event(event)
                return event
            return None

        if existing is None:
            state_arp_table[psrc] = {
                "mac": hwsrc,
                "first_seen": now,
                "last_seen": now,
                "last_alert_ts": 0.0,
            }
            _enforce_dict_bound(state_arp_table)
        else:
            existing["last_seen"] = now

    return None


def detect_threats(packet: Any, device_config: Dict[str, Any], is_simulated: bool = False):
    """
    Rule-based detection engine supporting Layer-2 ARP and Layer-3 IPv4/IPv6.
    Dynamically applies user-configured policy thresholds from config/app_config.json.
    """
    # 0. Layer-2 ARP Spoofing & Gateway Impersonation Check
    if ARP in packet:
        detect_arp_spoofing(packet, device_config=device_config, is_simulated=is_simulated)
        if IP not in packet and IPv6 not in packet:
            return

    if IP in packet:
        src_ip = str(packet[IP].src)
        dst_ip = str(packet[IP].dst)
    elif IPv6 in packet:
        src_ip = str(packet[IPv6].src)
        dst_ip = str(packet[IPv6].dst)
    else:
        return

    pkt_len = len(packet)
    current_time = time.time()

    policy = get_active_policy()
    port_scan_thresh = max(3, int(policy.get("port_scan_threshold", PORT_SCAN_THRESHOLD)))
    port_scan_win = max(2, int(policy.get("port_scan_window_sec", PORT_SCAN_WINDOW)))
    surge_bytes_thresh = max(1, int(policy.get("traffic_surge_mb", 50))) * 1024 * 1024
    access_viol_thresh = max(5, int(policy.get("access_violation_threshold", ACCESS_VIOLATION_THRESHOLD)))
    access_viol_ports = set(policy.get("access_violation_ports", DEFAULT_ACCESS_VIOLATION_PORTS))
    udp_flood_thresh = max(30, int(policy.get("udp_flood_packets_5s", UDP_FLOOD_PACKET_THRESHOLD)))

    dst_port = None
    if TCP in packet:
        dst_port = int(packet[TCP].dport)
    elif UDP in packet:
        dst_port = int(packet[UDP].dport)

    with _state_lock:
        # -----------------------------------------------------------------
        # 1. TCP SYN Port Scan Detection (Registered & Unregistered LAN Hosts)
        # -----------------------------------------------------------------
        is_tcp_syn = TCP in packet and (packet[TCP].flags == "S" or str(packet[TCP].flags) == "S")
        if is_tcp_syn and dst_port is not None:
            target_name = _resolve_target_device_name(device_config, dst_ip)
            if target_name is not None:
                pair = (src_ip, dst_ip)
                if pair not in state_port_scan or (
                    current_time - state_port_scan[pair]["first_seen"] > port_scan_win
                ):
                    state_port_scan[pair] = {
                        "first_seen": current_time,
                        "ports": set(),
                        "single_port_repeats": 0,
                        "alerted": False,
                    }
                    _enforce_dict_bound(state_port_scan)

                entry = state_port_scan[pair]
                if dst_port in entry["ports"] and len(entry["ports"]) == 1:
                    entry["single_port_repeats"] = entry.get("single_port_repeats", 0) + 1
                elif dst_port not in entry["ports"] and len(entry["ports"]) == 1 and entry.get("single_port_repeats", 0) > 0:
                    entry["ports"].clear()
                    entry["single_port_repeats"] = 0
                    entry["first_seen"] = current_time

                entry["ports"].add(dst_port)

                if len(entry["ports"]) >= port_scan_thresh and not entry.get("alerted", False):
                    entry["alerted"] = True
                    event = {
                        "timestamp": datetime.now().isoformat(),
                        "alert_type": "PORT_SCAN",
                        "severity": "HIGH",
                        "classification": "SIMULATED_EVENT" if is_simulated else "CONFIRMED_THREAT",
                        "is_simulated": bool(is_simulated),
                        "protocol": "TCP",
                        "source_module": "Rule Engine",
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "dst_device": target_name,
                        "port_count": len(entry["ports"]),
                        "ports": sorted(list(entry["ports"])),
                        "details": f"TCP SYN scan targeting {len(entry['ports'])} unique ports on {target_name}",
                    }
                    log_security_event(event)

        # -----------------------------------------------------------------
        # 2. UDP Port Scan & Dedicated UDP Flood Detection
        # -----------------------------------------------------------------
        if UDP in packet and dst_port is not None and not _is_multicast_or_broadcast_ip(dst_ip):
            target_name = _resolve_target_device_name(device_config, dst_ip)
            if target_name is not None:
                pair = (src_ip, dst_ip)
                # 2a. UDP Port Scan (excluding ephemeral DNS/NTP responses from port 53/123)
                sport = int(packet[UDP].sport)
                if sport not in (53, 123, 5353, 1900):
                    if pair not in state_udp_port_scan or (
                        current_time - state_udp_port_scan[pair]["first_seen"] > port_scan_win
                    ):
                        state_udp_port_scan[pair] = {
                            "first_seen": current_time,
                            "ports": set(),
                            "alerted": False,
                        }
                        _enforce_dict_bound(state_udp_port_scan)

                    u_entry = state_udp_port_scan[pair]
                    u_entry["ports"].add(dst_port)
                    if len(u_entry["ports"]) >= port_scan_thresh and not u_entry.get("alerted", False):
                        u_entry["alerted"] = True
                        log_security_event({
                            "timestamp": datetime.now().isoformat(),
                            "alert_type": "UDP_PORT_SCAN",
                            "severity": "HIGH",
                            "classification": "SIMULATED_EVENT" if is_simulated else "CONFIRMED_THREAT",
                            "is_simulated": bool(is_simulated),
                            "protocol": "UDP",
                            "source_module": "Rule Engine",
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "dst_device": target_name,
                            "port_count": len(u_entry["ports"]),
                            "ports": sorted(list(u_entry["ports"])),
                            "details": f"UDP port scan targeting {len(u_entry['ports'])} unique UDP ports on {target_name}",
                        })

                # 2b. Dedicated UDP Flood Detection
                if pair not in state_udp_flood:
                    state_udp_flood[pair] = {"timestamps": [], "bytes": 0, "count": 0}
                    _enforce_dict_bound(state_udp_flood)
                uf_entry = state_udp_flood[pair]
                valid_u_ts = [
                    ts for ts in uf_entry["timestamps"]
                    if current_time - ts <= UDP_FLOOD_WINDOW_SEC
                ]
                valid_u_ts.append(current_time)
                uf_entry["timestamps"] = valid_u_ts
                uf_entry["count"] = len(valid_u_ts)
                if uf_entry["count"] >= udp_flood_thresh:
                    pps = round(uf_entry["count"] / float(UDP_FLOOD_WINDOW_SEC), 1)
                    log_security_event({
                        "timestamp": datetime.now().isoformat(),
                        "alert_type": "UDP_FLOOD",
                        "severity": "CRITICAL" if uf_entry["count"] >= udp_flood_thresh * 2 else "HIGH",
                        "classification": "SIMULATED_EVENT" if is_simulated else "CONFIRMED_THREAT",
                        "is_simulated": bool(is_simulated),
                        "protocol": "UDP",
                        "source_module": "Rule Engine",
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "dst_device": target_name,
                        "dst_port": dst_port,
                        "details": (
                            f"UDP packet flood targeting {target_name} (port {dst_port}): "
                            f"{uf_entry['count']} UDP packets in {UDP_FLOOD_WINDOW_SEC}s ({pps} pkt/s)"
                        ),
                    })
                    uf_entry["timestamps"].clear()
                    uf_entry["count"] = 0

        # -----------------------------------------------------------------
        # 3. Volumetric Traffic Surge Engine (Sliding Window Byte Decay)
        # -----------------------------------------------------------------
        if src_ip not in state_traffic_surge:
            state_traffic_surge[src_ip] = {"samples": [], "timestamps": [], "bytes": 0}
            _enforce_dict_bound(state_traffic_surge)

        samples = [
            (ts, b) for ts, b in state_traffic_surge[src_ip]["samples"]
            if current_time - ts <= TIME_WINDOW_SEC
        ]
        samples.append((current_time, pkt_len))
        state_traffic_surge[src_ip]["samples"] = samples
        state_traffic_surge[src_ip]["timestamps"] = [ts for ts, _ in samples]
        state_traffic_surge[src_ip]["bytes"] = sum(b for _, b in samples)

        if state_traffic_surge[src_ip]["bytes"] > surge_bytes_thresh:
            mb = state_traffic_surge[src_ip]["bytes"] / (1024 * 1024)
            log_security_event({
                "timestamp": datetime.now().isoformat(),
                "alert_type": "TRAFFIC_SURGE",
                "severity": "CRITICAL",
                "classification": "SIMULATED_EVENT" if is_simulated else "CONFIRMED_THREAT",
                "is_simulated": bool(is_simulated),
                "protocol": "TCP" if TCP in packet else ("UDP" if UDP in packet else "IP"),
                "source_module": "Rule Engine",
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "bytes": state_traffic_surge[src_ip]["bytes"],
                "details": f"Volumetric traffic surge: {mb:.2f} MB in {TIME_WINDOW_SEC}s window",
            })
            state_traffic_surge[src_ip]["samples"].clear()
            state_traffic_surge[src_ip]["timestamps"].clear()
            state_traffic_surge[src_ip]["bytes"] = 0

        # -----------------------------------------------------------------
        # 4. Access Violation Engine (TCP SYN bursts to management ports)
        # -----------------------------------------------------------------
        if is_tcp_syn and dst_port and dst_port in access_viol_ports:
            if src_ip not in state_access_violation:
                state_access_violation[src_ip] = {"timestamps": [], "count": 0}
                _enforce_dict_bound(state_access_violation)

            valid_ts = [
                ts for ts in state_access_violation[src_ip]["timestamps"]
                if current_time - ts <= TIME_WINDOW_SEC
            ]
            valid_ts.append(current_time)
            state_access_violation[src_ip]["timestamps"] = valid_ts
            state_access_violation[src_ip]["count"] = len(valid_ts)

            if state_access_violation[src_ip]["count"] > access_viol_thresh:
                attempts = state_access_violation[src_ip]["count"]
                sev = "CRITICAL" if attempts >= 35 else "HIGH"
                log_security_event({
                    "timestamp": datetime.now().isoformat(),
                    "alert_type": "ACCESS_VIOLATION",
                    "severity": sev,
                    "classification": "SIMULATED_EVENT" if is_simulated else "CONFIRMED_THREAT",
                    "is_simulated": bool(is_simulated),
                    "protocol": "TCP",
                    "source_module": "Rule Engine",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "attempts": attempts,
                    "details": f"{attempts} rapid TCP SYN attempts to management port {dst_port}",
                })
                state_access_violation[src_ip]["timestamps"].clear()
                state_access_violation[src_ip]["count"] = 0
