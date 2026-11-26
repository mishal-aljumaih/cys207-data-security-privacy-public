import atexit
import json
import os
import tempfile
import threading
import time
from datetime import datetime
from typing import Dict, List, Any, Optional, Callable

# ============================================================
# STORAGE MODULE (v2.5 Unified)
# Responsible for saving project data into JSON files
# ============================================================

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
LOGS_DIR = os.path.join(PROJECT_ROOT, "logs")

BANDWIDTH_FILE = os.path.join(DATA_DIR, "bandwidth.json")
DNS_FILE = os.path.join(DATA_DIR, "dns.json")
PROTOCOLS_FILE = os.path.join(DATA_DIR, "protocols.json")
STATS_FILE = os.path.join(DATA_DIR, "stats.json")
SECURITY_LOG_FILE = os.path.join(LOGS_DIR, "security.json")

from .database import get_db

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(LOGS_DIR, exist_ok=True)

_storage_lock = threading.Lock()
_last_bw_save_time = 0.0
_pending_bw_output = None
_last_sec_mirror_time = 0.0
_sec_mirror_cache: Optional[List[Dict[str, Any]]] = None
_cached_bw_data: Dict[str, Dict[str, Any]] = {}
_cached_bw_mtime = 0.0
_last_bw_db_snapshot_time = 0.0
BW_SAVE_INTERVAL_SEC = 1.0
BW_DB_SNAPSHOT_INTERVAL_SEC = 30.0


def _read_json(filepath: str, default: Any) -> Any:
    if not os.path.exists(filepath):
        return default
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if type(data) is type(default) else default
    except Exception:
        return default


def _write_json(filepath: str, data: Any, sync_disk: bool = False):
    """Atomically write JSON data via temp file + os.replace() without stalling the packet/UI thread."""
    parent = os.path.dirname(filepath)
    os.makedirs(parent, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            prefix=".tmp_",
            suffix=".json",
            delete=False,
        ) as tmp:
            tmp_path = tmp.name
            json.dump(data, tmp, indent=4, ensure_ascii=False)
            tmp.flush()
            if sync_disk:
                os.fsync(tmp.fileno())
        for attempt in range(6):
            try:
                os.replace(tmp_path, filepath)
                break
            except PermissionError:
                if attempt == 5:
                    raise
                time.sleep(0.015)
    except Exception:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


def _flush_bandwidth_to_disk(output, force_db_snapshot: bool = False):
    global _last_bw_save_time, _pending_bw_output, _last_bw_db_snapshot_time
    if output is None:
        return
    try:
        _write_json(BANDWIDTH_FILE, output)
        now = time.time()
        _last_bw_save_time = now
        _pending_bw_output = None
        if force_db_snapshot or _last_bw_db_snapshot_time == 0.0 or (now - _last_bw_db_snapshot_time) >= BW_DB_SNAPSHOT_INTERVAL_SEC:
            try:
                get_db().insert_device_traffic_snapshot(output)
                _last_bw_db_snapshot_time = now
            except Exception:
                pass
    except Exception as error:
        print(f"[ERROR] Could not save bandwidth data: {error}")


def flush_pending_bandwidth():
    """Flushes any buffered bandwidth or security mirror data to disk (called on shutdown)."""
    global _last_sec_mirror_time
    with _storage_lock:
        if _pending_bw_output is not None:
            _flush_bandwidth_to_disk(_pending_bw_output)
        if _sec_mirror_cache is not None:
            try:
                _write_json(SECURITY_LOG_FILE, _sec_mirror_cache, sync_disk=False)
                _last_sec_mirror_time = time.time()
            except Exception:
                pass


atexit.register(flush_pending_bandwidth)


def save_bandwidth_data(devices, bytes_to_mb, bytes_to_gb, force=False):
    global _pending_bw_output

    output = {}
    for config_mac, device in devices.items():
        output[config_mac] = {
            "name": device["name"],
            "type": device["type"],
            "mac": device["mac"],
            "configured_mac": device["configured_mac"],
            "ip": device["ip"],
            "packets": device["packets"],
            "upload_bytes": device["upload_bytes"],
            "download_bytes": device["download_bytes"],
            "local_bytes": device["local_bytes"],
            "total_bytes": device["total_bytes"],
            "upload_mb": round(bytes_to_mb(device["upload_bytes"]), 4),
            "download_mb": round(bytes_to_mb(device["download_bytes"]), 4),
            "local_mb": round(bytes_to_mb(device["local_bytes"]), 4),
            "total_mb": round(bytes_to_mb(device["total_bytes"]), 4),
            "upload_gb": round(bytes_to_gb(device["upload_bytes"]), 6),
            "download_gb": round(bytes_to_gb(device["download_bytes"]), 6),
            "local_gb": round(bytes_to_gb(device["local_bytes"]), 6),
            "total_gb": round(bytes_to_gb(device["total_bytes"]), 6),
            "first_seen": device["first_seen"],
            "last_seen": device["last_seen"]
        }

    now = time.time()
    with _storage_lock:
        _pending_bw_output = output
        # throttle disk writes to once per second so high packet rates don't slow down capture
        if force or _last_bw_save_time == 0.0 or (now - _last_bw_save_time) >= BW_SAVE_INTERVAL_SEC:
            _flush_bandwidth_to_disk(output, force_db_snapshot=bool(force))


def load_bandwidth_data() -> Dict[str, Dict[str, Any]]:
    global _cached_bw_data, _cached_bw_mtime
    with _storage_lock:
        if _pending_bw_output is not None:
            return dict(_pending_bw_output)
        try:
            mtime = os.path.getmtime(BANDWIDTH_FILE)
        except OSError:
            return _cached_bw_data
        if mtime != _cached_bw_mtime or not _cached_bw_data:
            _cached_bw_data = _read_json(BANDWIDTH_FILE, {})
            _cached_bw_mtime = mtime
        return _cached_bw_data


def save_dns_data(dns_record):
    if hasattr(dns_record, "to_dict"):
        dns_record = dns_record.to_dict()
    try:
        if "timestamp" not in dns_record:
            dns_record["timestamp"] = datetime.now().isoformat(timespec="seconds")
        get_db().insert_dns_query(dns_record)
    except Exception as error:
        print(f"[ERROR] Could not save DNS data: {error}")


def load_dns_data() -> List[Dict[str, Any]]:
    return get_db().query_dns(limit=1000)


def save_protocol_event(protocol_event: Dict[str, Any]):
    try:
        if "timestamp" not in protocol_event:
            protocol_event["timestamp"] = datetime.now().isoformat(timespec="seconds")
        get_db().insert_protocol_event(protocol_event)
    except Exception:
        pass


def load_protocol_events() -> List[Dict[str, Any]]:
    return get_db().query_protocol_events(limit=500)


def _classify_alert(event_data: Dict[str, Any]) -> str:
    """Distinguish SIMULATED_EVENT vs CONFIRMED_THREAT vs SUSPICIOUS_ACTIVITY vs NORMAL_TRAFFIC."""
    if event_data.get("is_simulated"):
        return "SIMULATED_EVENT"
    explicit = str(event_data.get("classification", "")).upper()
    if explicit in ("SIMULATED_EVENT", "CONFIRMED_THREAT", "SUSPICIOUS_ACTIVITY", "NORMAL_TRAFFIC"):
        return explicit
    sev = str(event_data.get("severity", "LOW")).upper()
    atype = str(event_data.get("alert_type", "")).upper()
    if sev in ("CRITICAL", "HIGH") or atype in (
        "PORT_SCAN", "TRAFFIC_SURGE", "ACCESS_VIOLATION",
        "HTTP_ATTACK_SIGNATURE", "ML_BRUTE_FORCE", "ML_POTENTIAL_EXFILTRATION",
    ):
        return "CONFIRMED_THREAT"
    return "SUSPICIOUS_ACTIVITY"


def log_security_event(event_data: Dict[str, Any]):
    """
    Saves a security alert into SQLite (data/home_nids.db) as the primary historical store
    and maintains backward-compatible JSON mirror in logs/security.json for legacy test scripts.
    """
    try:
        now_iso = datetime.now().isoformat()
        event = dict(event_data)
        if "timestamp" not in event:
            event["timestamp"] = now_iso
        event["is_simulated"] = bool(event.get("is_simulated", False))
        event["severity"] = str(event.get("severity", "LOW")).upper()
        if event["severity"] not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            event["severity"] = "LOW"
        event["protocol"] = str(event.get("protocol", "IP")).upper()
        event["classification"] = _classify_alert(event)
        if "details" not in event:
            if "ports" in event:
                event["details"] = (
                    f"Targeted {event.get('port_count', len(event['ports']))} unique ports "
                    f"on {event.get('dst_device', event.get('dst_ip', 'target'))}"
                )
            elif "bytes" in event:
                mb = event["bytes"] / (1024 * 1024)
                event["details"] = f"Traffic surge of {mb:.2f} MB in 10s window"
            elif "attempts" in event:
                event["details"] = (
                    f"{event['attempts']} rapid SYN attempts to port {event.get('dst_port', '')}"
                )
            else:
                event["details"] = event.get("alert_type", "Security event detected")

        event["evidence"] = {
            "src_ip": event.get("src_ip", ""),
            "dst_ip": event.get("dst_ip", ""),
            "timestamp": event["timestamp"],
            "protocol": event["protocol"],
            "reason": event["details"],
            "source_module": event.get("source_module", "NIDS Engine"),
            "is_simulated": event["is_simulated"],
        }

        db = get_db()
        global _sec_mirror_cache, _last_sec_mirror_time
        with _storage_lock:
            disk_empty = (not os.path.exists(SECURITY_LOG_FILE)) or os.path.getsize(SECURITY_LOG_FILE) <= 4
            if _sec_mirror_cache is None:
                _sec_mirror_cache = _read_json(SECURITY_LOG_FILE, [])
                if len(_sec_mirror_cache) == 0:
                    db.clear_alerts()
            elif disk_empty and len(_sec_mirror_cache) > 0:
                _sec_mirror_cache = []
                db.clear_alerts()

            is_new_insert, alert_id = db.insert_security_alert(event)

            if is_new_insert:
                event["hit_count"] = 1
                _sec_mirror_cache.append(event)
            elif _sec_mirror_cache:
                _sec_mirror_cache[-1]["hit_count"] = _sec_mirror_cache[-1].get("hit_count", 1) + 1
                _sec_mirror_cache[-1]["last_seen"] = event["timestamp"]

            now_t = time.time()
            if len(_sec_mirror_cache) <= 15 or (now_t - _last_sec_mirror_time) >= 0.5:
                _write_json(SECURITY_LOG_FILE, _sec_mirror_cache, sync_disk=False)
                _last_sec_mirror_time = now_t

        # Dispatch in-app & Windows desktop toast notification outside _storage_lock
        if is_new_insert:
            try:
                from src.core.notification_manager import get_notification_manager
                get_notification_manager().notify(
                    severity=event["severity"],
                    category="THREAT_ALERT",
                    title=str(event.get("alert_type", "SECURITY_ALERT")),
                    message=str(event.get("details", "")),
                    target_ip=str(event.get("src_ip") or event.get("dst_ip") or ""),
                    alert_id=alert_id,
                    is_simulated=event["is_simulated"],
                )
            except Exception:
                pass
    except Exception as error:
        print(f"[ERROR] Could not write to security log: {error}")


def load_alerts(limit: Optional[int] = None) -> List[Dict[str, Any]]:
    """Loads security alerts from SQLite (data/home_nids.db)."""
    return get_db().query_alerts(limit=limit)


def load_alerts_paginated(
    page: int = 1,
    page_size: int = 50,
    severity: str = "ALL",
    classification: str = "ALL",
    search: str = "",
    origin: str = "ALL",
    newest_first: bool = True,
) -> Dict[str, Any]:
    """Retrieve filtered and paginated alerts directly from SQLite via indexed queries."""
    return get_db().query_alerts_paginated(
        page=page,
        page_size=page_size,
        severity=severity,
        classification=classification,
        search=search,
        origin=origin,
        newest_first=newest_first,
    )


def clear_security_alerts():
    global _sec_mirror_cache
    get_db().clear_alerts()
    with _storage_lock:
        _sec_mirror_cache = []
        _write_json(SECURITY_LOG_FILE, [], sync_disk=False)


def save_engine_stats(stats: Dict[str, Any]):
    try:
        serializable = dict(stats)
        if "unique_ips_seen" in serializable and isinstance(serializable["unique_ips_seen"], set):
            serializable["unique_ips_count"] = len(serializable["unique_ips_seen"])
            serializable["unique_ips_seen"] = sorted(list(serializable["unique_ips_seen"]))[-200:]
        serializable["updated_at"] = datetime.now().isoformat(timespec="seconds")
        with _storage_lock:
            _write_json(STATS_FILE, serializable)
    except Exception:
        pass


def load_engine_stats() -> Dict[str, Any]:
    with _storage_lock:
        return _read_json(STATS_FILE, {})
