"""
Home-NIDS v2.5 - Network Device Discovery & Trust Manager
=========================================================
Automatically discovers devices on the local network (ARP table + known registry),
enriches MAC OUI vendor, hostname, and device type, detects newly connected or
suspicious/unknown devices in real time, manages trusted/untrusted status,
and maintains a persistent connection/disconnection history.
"""

import json
import os
import re
import socket
import subprocess
import threading
import time
from datetime import datetime
from typing import Dict, List, Optional, Any

from src.models.devices import load_devices, save_devices


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DISCOVERY_STATE_FILE = os.path.join(PROJECT_ROOT, "data", "discovery_state.json")
DEVICE_HISTORY_FILE = os.path.join(PROJECT_ROOT, "data", "device_history.json")


# Built-in OUI Vendor Prefix Directory (uppercase AA:BB:CC)
OUI_VENDORS: Dict[str, str] = {
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "08:00:27": "Oracle VirtualBox",
    "00:15:5D": "Microsoft Hyper-V",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "08:BF:B8": "ASUSTek Computer",
    "04:D4:C4": "ASUSTek Computer",
    "AC:22:0B": "ASUSTek Computer",
    "00:1A:11": "Google",
    "3C:5A:B4": "Google",
    "F4:F5:D8": "Google",
    "00:17:F2": "Apple",
    "28:CF:E9": "Apple",
    "3C:15:C2": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "D8:BB:2C": "Apple",
    "00:1E:C2": "Apple",
    "00:16:6C": "Samsung",
    "28:27:BF": "Samsung",
    "50:01:BB": "Samsung",
    "8C:77:12": "Samsung",
    "CC:07:AB": "Samsung",
    "00:1B:63": "Apple",
    "00:25:00": "Apple",
    "18:E8:29": "Ubiquiti",
    "74:83:C2": "Ubiquiti",
    "B4:FB:E4": "Ubiquiti",
    "50:C7:BF": "TP-Link",
    "98:DA:C4": "TP-Link",
    "B0:BE:76": "TP-Link",
    "C0:25:E9": "TP-Link",
    "E8:DE:27": "TP-Link",
    "14:CC:20": "TP-Link",
    "00:14:BF": "Linksys",
    "C0:56:27": "Linksys / Belkin",
    "20:4E:7F": "NETGEAR",
    "A0:40:A0": "NETGEAR",
    "C4:04:15": "NETGEAR",
    "00:1E:58": "D-Link",
    "1C:7E:E5": "D-Link",
    "00:0E:C6": "ASIX / USB-LAN",
    "00:E0:4C": "Realtek",
    "52:54:00": "QEMU / KVM",
    "00:1B:21": "Intel",
    "3C:97:0E": "Intel / Lenovo",
    "48:2A:E3": "Intel",
    "80:86:F2": "Intel",
    "A4:34:D9": "Intel",
    "00:1D:09": "Dell",
    "18:03:73": "Dell",
    "F8:BC:12": "Dell",
    "00:1A:4B": "HP",
    "3C:D9:2B": "HP",
    "D4:C9:EF": "HP",
    "24:0A:C4": "Espressif (IoT)",
    "30:AE:A4": "Espressif (IoT)",
    "EC:FA:BC": "Espressif (IoT)",
    "00:E0:FC": "Huawei",
    "48:46:FB": "Huawei",
    "64:16:66": "Xiaomi",
    "78:11:DC": "Xiaomi",
    "00:04:1F": "Sony",
    "70:9E:29": "Sony",
    "00:50:F2": "Microsoft",
    "28:18:78": "Microsoft",
}


def lookup_vendor(mac: str) -> str:
    """Resolve OUI manufacturer/vendor from a MAC address."""
    if not mac:
        return "Unknown"
    norm = mac.strip().upper().replace("-", ":")
    parts = norm.split(":")
    if len(parts) < 3:
        return "Unknown"
    prefix = ":".join(parts[:3])
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    # Locally administered MAC (randomised Wi-Fi MACs have bit 1 of first octet set)
    # modern phones randomize their MACs, so we label them instead of showing Unknown
    try:
        first_octet = int(parts[0], 16)
        if first_octet & 0x02:
            return "Randomized / Private MAC"
    except ValueError:
        pass
    return "Unknown Vendor"


def infer_device_type(vendor: str, hostname: str, is_gateway: bool = False) -> str:
    """Infer a friendly device category from vendor, hostname, or gateway role."""
    if is_gateway:
        return "Router / Gateway"
    text = f"{vendor} {hostname}".lower()
    if any(k in text for k in ("iphone", "ipad", "android", "pixel", "galaxy", "xiaomi", "samsung")):
        return "Mobile / Tablet"
    if any(k in text for k in ("espressif", "raspberry", "iot", "cam", "plug", "nest", "echo")):
        return "IoT / Smart Device"
    if any(k in text for k in ("vmware", "virtualbox", "hyper-v", "qemu")):
        return "Virtual Machine"
    if any(k in text for k in ("tp-link", "netgear", "linksys", "ubiquiti", "d-link", "router", "gateway")):
        return "Network Infrastructure"
    if any(k in text for k in ("dell", "hp", "lenovo", "intel", "asus", "desktop", "laptop", "macbook", "microsoft")):
        return "Workstation / PC"
    if "sony" in text:
        return "Console / Media"
    return "Network Device"


class NetworkDiscoveryManager:
    """Discovers LAN devices, tracks trust status, detects IP/MAC conflicts, and calculates endpoint risk."""

    MAX_HISTORY_ENTRIES = 500

    def __init__(self, config_path: Optional[str] = None):
        self.config_path = config_path
        self.lock = threading.Lock()
        self._hostname_cache: Dict[str, str] = {}
        self.discovered: Dict[str, Dict[str, Any]] = self._read_json(DISCOVERY_STATE_FILE, {})
        self.history: List[Dict[str, Any]] = self._read_json(DEVICE_HISTORY_FILE, [])[-self.MAX_HISTORY_ENTRIES:]

    @staticmethod
    def _read_json(path: str, default: Any) -> Any:
        if not os.path.exists(path):
            return default
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if type(data) is type(default) else default
        except Exception:
            return default

    @staticmethod
    def _write_json(path: str, data: Any):
        from src.models.storage import _write_json as atomic_write_json
        atomic_write_json(path, data)

    def _resolve_hostname(self, ip: str) -> str:
        if ip in self._hostname_cache:
            return self._hostname_cache[ip]
        result_box = ["-"]

        def _lookup():
            try:
                host = socket.gethostbyaddr(ip)[0]
                if host:
                    result_box[0] = host
            except Exception:
                pass

        t = threading.Thread(target=_lookup, daemon=True)
        t.start()
        t.join(timeout=0.18)
        self._hostname_cache[ip] = result_box[0]
        return self._hostname_cache[ip]

    def _append_history(self, event_type: str, mac: str, ip: str, hostname: str, vendor: str, details: str):
        ts = datetime.now().isoformat(timespec="seconds")
        entry = {
            "timestamp": ts,
            "event": event_type,
            "mac": mac,
            "ip": ip,
            "hostname": hostname,
            "vendor": vendor,
            "details": details,
        }
        self.history.append(entry)
        if len(self.history) > self.MAX_HISTORY_ENTRIES:
            self.history = self.history[-self.MAX_HISTORY_ENTRIES:]
        try:
            from src.models.database import get_db
            get_db().insert_device_history(event_type, mac, ip, hostname, vendor, details, timestamp=ts)
        except Exception:
            pass
        self._write_json(DEVICE_HISTORY_FILE, self.history)

    @staticmethod
    def _parse_arp_table() -> List[Dict[str, str]]:
        """Read current OS ARP cache without requiring elevated privileges."""
        results: List[Dict[str, str]] = []
        try:
            kwargs: Dict[str, Any] = {"capture_output": True, "text": True, "timeout": 4}
            if os.name == "nt":
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            proc = subprocess.run(["arp", "-a"], **kwargs)
            output = proc.stdout or ""
            # Matches IPv4 and MAC (aa-bb-cc-dd-ee-ff or aa:bb:cc:dd:ee:ff)
            pattern = re.compile(
                r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+(\w+)"
            )
            for line in output.splitlines():
                m = pattern.search(line)
                if not m:
                    continue
                ip, raw_mac, arp_type = m.groups()
                mac = raw_mac.replace("-", ":").lower()
                # Skip broadcast, multicast, and all-zero MACs
                if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                    continue
                if ip.startswith("224.") or ip.startswith("239.") or ip.endswith(".255"):
                    continue
                results.append({"ip": ip, "mac": mac, "arp_type": arp_type.lower()})
        except Exception:
            pass
        return results

    def scan_network(self, gateway_ip: Optional[str] = None) -> Dict[str, Any]:
        """
        Discover devices currently visible on the LAN, compare against known
        devices in config/devices.json, detect newly connected/disconnected
        devices, and highlight unknown or untrusted hosts.
        """
        arp_entries = self._parse_arp_table()
        known_cfg = load_devices(self.config_path) if self.config_path else load_devices()
        now_iso = datetime.now().isoformat(timespec="seconds")

        seen_macs = set()
        new_devices: List[Dict[str, Any]] = []
        suspicious_devices: List[Dict[str, Any]] = []

        # Resolve hostnames outside self.lock so UI/telemetry readers never block on DNS/NetBIOS
        resolved_hostnames: Dict[str, str] = {}
        for entry in arp_entries:
            ip = entry["ip"]
            if ip not in resolved_hostnames:
                resolved_hostnames[ip] = self._resolve_hostname(ip)

        with self.lock:
            # Map IP -> MACs in current ARP scan to detect duplicate IP / MAC conflicts
            scan_ip_to_macs: Dict[str, List[str]] = {}
            for entry in arp_entries:
                scan_ip_to_macs.setdefault(entry["ip"], []).append(entry["mac"])
            for reg_mac_raw, reg_info in known_cfg.items():
                reg_mac = reg_mac_raw.lower()
                if reg_mac != "00:00:00:00:00:00" and isinstance(reg_info, dict) and reg_info.get("enabled", True):
                    r_ip = reg_info.get("ip", "")
                    if r_ip and r_ip in scan_ip_to_macs and reg_mac not in scan_ip_to_macs[r_ip]:
                        scan_ip_to_macs[r_ip].append(reg_mac)

            for entry in arp_entries:
                mac = entry["mac"]
                ip = entry["ip"]
                seen_macs.add(mac)

                known_info = known_cfg.get(mac)
                prev_record = self.discovered.get(mac)
                vendor = lookup_vendor(mac)
                hostname = resolved_hostnames.get(ip, "-")
                is_gw = bool(gateway_ip and ip == gateway_ip)
                dev_type = (
                    known_info.get("type")
                    if known_info and known_info.get("type")
                    else infer_device_type(vendor, hostname, is_gateway=is_gw)
                )

                # Determine trust status
                if prev_record and prev_record.get("trust_status") in ("TRUSTED", "UNTRUSTED", "BLOCKED"):
                    trust_status = prev_record["trust_status"]
                elif known_info:
                    trust_status = "TRUSTED" if known_info.get("enabled", True) else "UNTRUSTED"
                else:
                    trust_status = "NEW / UNKNOWN"

                is_known = known_info is not None
                is_new = prev_record is None and not is_known

                prev_ip = prev_record.get("ip", "") if prev_record else ""
                conflicting_macs = [m for m in scan_ip_to_macs.get(ip, []) if m != mac]
                conflict_str = ", ".join(conflicting_macs) if conflicting_macs else ""

                record = {
                    "mac": mac,
                    "ip": ip,
                    "previous_ip": prev_ip if (prev_ip and prev_ip != ip) else (prev_record.get("previous_ip", "") if prev_record else ""),
                    "ip_conflict_with": conflict_str,
                    "hostname": hostname if hostname != "-" else (known_info.get("name", "-") if known_info else "-"),
                    "vendor": vendor,
                    "device_type": dev_type,
                    "known_name": known_info.get("name", "") if known_info else "",
                    "is_known": is_known,
                    "is_gateway": is_gw,
                    "trust_status": trust_status,
                    "isolation_mechanism": prev_record.get("isolation_mechanism", "NONE") if prev_record else "NONE",
                    "quarantine_status": prev_record.get("quarantine_status", "NONE") if prev_record else "NONE",
                    "online": True,
                    "first_seen": prev_record.get("first_seen", now_iso) if prev_record else now_iso,
                    "last_seen": now_iso,
                }

                # Detect IP address change for an existing MAC
                if prev_record is not None and prev_ip and prev_ip != ip:
                    self._append_history(
                        "IP_CHANGED",
                        mac,
                        ip,
                        record["hostname"],
                        vendor,
                        f"Endpoint IP changed from {prev_ip} to {ip}",
                    )

                # Detect MAC/IP Conflict
                if conflicting_macs and (not prev_record or prev_record.get("ip_conflict_with") != conflict_str):
                    c_detail = f"MAC/IP conflict on {ip}: claimed by {mac} and {conflict_str}"
                    self._append_history("MAC_IP_CONFLICT", mac, ip, record["hostname"], vendor, c_detail)
                    try:
                        from src.models.storage import log_security_event
                        log_security_event({
                            "timestamp": datetime.now().isoformat(),
                            "alert_type": "ARP_SPOOFING",
                            "severity": "HIGH",
                            "classification": "CONFIRMED_THREAT",
                            "is_simulated": False,
                            "protocol": "ARP",
                            "source_module": "LAN Discovery",
                            "src_ip": ip,
                            "dst_ip": ip,
                            "details": c_detail,
                        })
                    except Exception:
                        pass

                if prev_record is None:
                    ev = "NEW_DEVICE" if not is_known else "CONNECTED"
                    detail = (
                        f"New unknown device discovered ({ip}, {vendor})"
                        if not is_known
                        else f"Known device '{known_info.get('name', mac)}' connected at {ip}"
                    )
                    self._append_history(ev, mac, ip, record["hostname"], vendor, detail)
                    if not is_known:
                        try:
                            from src.core.notification_manager import get_notification_manager
                            get_notification_manager().notify(
                                severity="MEDIUM",
                                category="DEVICE_DISCOVERY",
                                title="New Unverified LAN Device",
                                message=f"{vendor} endpoint detected at {ip} ({mac})",
                                target_ip=ip,
                            )
                        except Exception:
                            pass
                elif not prev_record.get("online", False):
                    self._append_history(
                        "CONNECTED",
                        mac,
                        ip,
                        record["hostname"],
                        vendor,
                        f"Device reconnected at {ip}",
                    )

                self.discovered[mac] = record
                if is_new:
                    new_devices.append(record)
                if trust_status in ("NEW / UNKNOWN", "UNTRUSTED"):
                    suspicious_devices.append(record)

            # Mark previously online devices that disappeared from ARP as disconnected
            for mac, prev_record in list(self.discovered.items()):
                if mac not in seen_macs and prev_record.get("online", False):
                    prev_record["online"] = False
                    self._append_history(
                        "DISCONNECTED",
                        mac,
                        prev_record.get("ip", ""),
                        prev_record.get("hostname", "-"),
                        prev_record.get("vendor", "Unknown"),
                        "Device no longer present in ARP table",
                    )

            self._write_json(DISCOVERY_STATE_FILE, self.discovered)

            all_devices = sorted(
                self.discovered.values(),
                key=lambda d: (not d.get("online", False), d.get("trust_status") == "TRUSTED", d.get("ip", "")),
            )

        return {
            "devices": all_devices,
            "new_devices": new_devices,
            "suspicious_devices": suspicious_devices,
            "total": len(all_devices),
            "online_count": sum(1 for d in all_devices if d.get("online")),
        }

    def set_trust_status(self, mac: str, trusted: bool) -> Dict[str, Any]:
        """Assign TRUSTED or UNTRUSTED status to a discovered device and sync devices.json."""
        norm_mac = mac.strip().lower()
        with self.lock:
            rec = self.discovered.get(norm_mac)
            if not rec:
                return {"ok": False, "message": f"Device {norm_mac} not found in discovery cache."}

            new_status = "TRUSTED" if trusted else "UNTRUSTED"
            rec["trust_status"] = new_status

            cfg = load_devices(self.config_path) if self.config_path else load_devices()
            if trusted:
                if norm_mac not in cfg:
                    cfg[norm_mac] = {
                        "name": rec.get("hostname") if rec.get("hostname", "-") != "-" else f"Device-{norm_mac[-5:]}",
                        "ip": rec.get("ip", ""),
                        "type": rec.get("device_type", "Network Device"),
                        "enabled": True,
                    }
                else:
                    cfg[norm_mac]["enabled"] = True
                    if rec.get("ip"):
                        cfg[norm_mac]["ip"] = rec["ip"]
                rec["is_known"] = True
                rec["known_name"] = cfg[norm_mac]["name"]
            else:
                if norm_mac in cfg:
                    cfg[norm_mac]["enabled"] = False

            if self.config_path:
                save_devices(cfg, self.config_path)
            else:
                save_devices(cfg)

            self._write_json(DISCOVERY_STATE_FILE, self.discovered)
            self._append_history(
                "TRUST_CHANGED",
                norm_mac,
                rec.get("ip", ""),
                rec.get("hostname", "-"),
                rec.get("vendor", "Unknown"),
                f"Status updated to {new_status}",
            )
            try:
                from src.models.database import get_db
                get_db().insert_audit_log(
                    "DEVICE_TRUST",
                    f"{norm_mac} ({rec.get('ip', '')})",
                    "SUCCESS",
                    f"Operator updated endpoint trust status to {new_status}",
                )
            except Exception:
                pass
            return {"ok": True, "status": new_status, "device": dict(rec)}

    def quarantine_device(self, mac: str, router_manager: Any = None, confirmed: bool = False) -> Dict[str, Any]:
        """
        Phase 3.5 Verified Device Quarantine:
        - Requires explicit user confirmation (`confirmed=True`).
        - Attempts verified router-level block if supported & authenticated;
          otherwise attempts verified Windows Firewall host isolation (`netsh advfirewall`).
        - If neither network isolation mechanism can be verified (e.g. non-Admin process +
          read-only ISP ONT/router), marks the device `UNTRUSTED (NOT BLOCKED)` and
          honestly reports that network blocking is NOT active.
        """
        if not confirmed:
            return {
                "ok": False,
                "blocked": False,
                "isolation_state": "UNCHANGED",
                "message": "Explicit user confirmation is required before quarantining a device.",
            }

        norm_mac = mac.strip().lower()
        with self.lock:
            rec = self.discovered.get(norm_mac)
            if not rec:
                return {"ok": False, "blocked": False, "isolation_state": "NOT_FOUND", "message": "Device not found."}
            ip = rec.get("ip", "")
            hostname = rec.get("hostname", "-")
            vendor = rec.get("vendor", "Unknown")

        # 1. Try verified router-level block if supported & authenticated
        if router_manager is not None:
            can_mod, _ = router_manager.can_modify_settings()
            if can_mod:
                r_res = router_manager.block_mac(norm_mac, ip)
                if r_res.get("ok") and r_res.get("blocked"):
                    with self.lock:
                        self.discovered[norm_mac]["trust_status"] = "BLOCKED"
                        self.discovered[norm_mac]["isolation_mechanism"] = "ROUTER_API_VERIFIED"
                        self.discovered[norm_mac]["quarantine_status"] = "BLOCKED (ROUTER)"
                        self._write_json(DISCOVERY_STATE_FILE, self.discovered)
                    self._record_quarantine_audit_and_notif(
                        "QUARANTINE", norm_mac, ip, "SUCCESS",
                        "Device blocked and verified via authenticated Router API (network-wide)."
                    )
                    return {
                        "ok": True,
                        "blocked": True,
                        "quarantine_status": "BLOCKED",
                        "isolation_scope": "NETWORK_WIDE_ROUTER",
                        "isolation_state": "BLOCKED (ROUTER API VERIFIED)",
                        "message": f"Device {norm_mac} ({ip}) is actively blocked network-wide via Router API.",
                    }

        # 2. Try verified local Windows Firewall host-level isolation (requires Administrator)
        fw_verified = False
        rule_name = f"HomeNIDS_Quarantine_{norm_mac.replace(':', '')}"
        if os.name == "nt" and ip and ip not in ("127.0.0.1", "0.0.0.0"):
            try:
                kwargs = {"capture_output": True, "text": True, "timeout": 4, "creationflags": subprocess.CREATE_NO_WINDOW}
                add_proc = subprocess.run(
                    [
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={rule_name}", "dir=in", "action=block", f"remoteip={ip}",
                    ],
                    **kwargs,
                )
                if add_proc.returncode == 0:
                    subprocess.run(
                        [
                            "netsh", "advfirewall", "firewall", "add", "rule",
                            f"name={rule_name}", "dir=out", "action=block", f"remoteip={ip}",
                        ],
                        **kwargs,
                    )
                    chk_proc = subprocess.run(
                        ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
                        **kwargs,
                    )
                    if chk_proc.returncode == 0 and rule_name in (chk_proc.stdout or ""):
                        fw_verified = True
            except Exception:
                fw_verified = False

        if fw_verified:
            with self.lock:
                self.discovered[norm_mac]["trust_status"] = "BLOCKED"
                self.discovered[norm_mac]["isolation_mechanism"] = "LOCAL_HOST_FIREWALL_ONLY"
                self.discovered[norm_mac]["quarantine_status"] = "BLOCKED (LOCAL FW)"
                self._write_json(DISCOVERY_STATE_FILE, self.discovered)
                self._append_history(
                    "QUARANTINED",
                    norm_mac,
                    ip,
                    hostname,
                    vendor,
                    "Blocked on local NIDS host via verified Windows Firewall rule (not LAN-wide)",
                )
            msg = (
                f"Verified local Windows Firewall rule ({rule_name}) is blocking traffic between this NIDS host PC and {ip}. "
                "Note: Local host firewall isolation does not block LAN-wide traffic to other devices or the router."
            )
            self._record_quarantine_audit_and_notif("QUARANTINE", norm_mac, ip, "SUCCESS", msg)
            return {
                "ok": True,
                "blocked": True,
                "quarantine_status": "BLOCKED",
                "isolation_scope": "LOCAL_HOST_FIREWALL_ONLY",
                "isolation_state": "BLOCKED (LOCAL HOST FIREWALL ONLY)",
                "message": msg,
            }

        # 3. Fallback: Neither router API nor Admin firewall block could be verified -> FAILED block, mark UNTRUSTED only
        self.set_trust_status(norm_mac, trusted=False)
        with self.lock:
            if norm_mac in self.discovered:
                self.discovered[norm_mac]["isolation_mechanism"] = "FAILED_NOT_BLOCKED (UNTRUSTED ONLY)"
                self.discovered[norm_mac]["quarantine_status"] = "FAILED (UNTRUSTED)"
                self._write_json(DISCOVERY_STATE_FILE, self.discovered)
        msg = (
            f"Quarantine block FAILED for {norm_mac} ({ip}) — endpoint marked UNTRUSTED (Monitored Only, NOT BLOCKED). "
            "Router is in Read-Only mode and local Windows Firewall rule creation requires Administrator privileges."
        )
        self._record_quarantine_audit_and_notif("QUARANTINE", norm_mac, ip, "UNTRUSTED_ONLY", msg)
        return {
            "ok": True,
            "blocked": False,
            "quarantine_status": "FAILED",
            "isolation_scope": "NONE",
            "isolation_state": "FAILED — UNTRUSTED (NOT BLOCKED)",
            "message": msg,
        }

    def unquarantine_device(self, mac: str, restore_trusted: bool = False, confirmed: bool = False) -> Dict[str, Any]:
        """
        Restore / unquarantine a device after explicit user confirmation (`confirmed=True`).
        Removes any verified Windows Firewall quarantine rule and updates trust status & audit log.
        """
        if not confirmed:
            return {"ok": False, "message": "Explicit user confirmation is required to unquarantine a device."}

        norm_mac = mac.strip().lower()
        with self.lock:
            rec = self.discovered.get(norm_mac)
            if not rec:
                return {"ok": False, "message": "Device not found."}
            ip = rec.get("ip", "")
            hostname = rec.get("hostname", "-")
            vendor = rec.get("vendor", "Unknown")

        rule_name = f"HomeNIDS_Quarantine_{norm_mac.replace(':', '')}"
        fw_removed = False
        if os.name == "nt":
            try:
                kwargs = {"capture_output": True, "text": True, "timeout": 4, "creationflags": subprocess.CREATE_NO_WINDOW}
                del_proc = subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                    **kwargs,
                )
                fw_removed = (del_proc.returncode == 0)
            except Exception:
                fw_removed = False

        new_state = "TRUSTED" if restore_trusted else "UNTRUSTED"
        self.set_trust_status(norm_mac, trusted=restore_trusted)
        with self.lock:
            if norm_mac in self.discovered:
                self.discovered[norm_mac]["isolation_mechanism"] = "NONE"
                self.discovered[norm_mac]["quarantine_status"] = "NONE"
                self._write_json(DISCOVERY_STATE_FILE, self.discovered)
            self._append_history(
                "UNQUARANTINED",
                norm_mac,
                ip,
                hostname,
                vendor,
                f"Restored from quarantine to {new_state} (Firewall rule removed: {fw_removed})",
            )

        msg = f"Device {norm_mac} ({ip}) unquarantined and set to {new_state}."
        self._record_quarantine_audit_and_notif("UNQUARANTINE", norm_mac, ip, "SUCCESS", msg)
        return {"ok": True, "status": new_state, "firewall_rule_removed": fw_removed, "message": msg}

    @staticmethod
    def calculate_device_risk(
        device_rec: Dict[str, Any],
        recent_alerts: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Calculate a deterministic, explainable 0-100 Per-Device Risk Indicator
        based on trust status, quarantine state, MAC/IP conflicts, randomized MAC,
        and real security alerts involving the device's IP address.
        """
        score = 0
        reasons: List[str] = []

        trust = str(device_rec.get("trust_status", "NEW / UNKNOWN")).upper()
        if trust == "BLOCKED":
            score += 45
            reasons.append("Endpoint is flagged BLOCKED / Quarantined (+45)")
        elif trust == "UNTRUSTED":
            score += 35
            reasons.append("Endpoint is classified UNTRUSTED (+35)")
        elif trust == "NEW / UNKNOWN":
            score += 20
            reasons.append("Unverified NEW / UNKNOWN device on LAN (+20)")

        if device_rec.get("ip_conflict_with"):
            score += 40
            reasons.append(f"Active MAC/IP conflict with {device_rec['ip_conflict_with']} (+40)")

        if device_rec.get("previous_ip"):
            score += 10
            reasons.append(f"Recent IP address change from {device_rec['previous_ip']} (+10)")

        vendor = str(device_rec.get("vendor", ""))
        if "Randomized" in vendor:
            score += 10
            reasons.append("Randomized / locally administered MAC address (+10)")

        dev_ip = str(device_rec.get("ip", "")).strip()
        if dev_ip and recent_alerts:
            src_crit_high = 0
            src_med_low = 0
            dst_targeted = 0
            for a in recent_alerts:
                if a.get("is_simulated"):
                    continue
                sev = str(a.get("severity", "LOW")).upper()
                if a.get("src_ip") == dev_ip:
                    if sev in ("CRITICAL", "HIGH"):
                        src_crit_high += 1
                    else:
                        src_med_low += 1
                elif a.get("dst_ip") == dev_ip and sev in ("CRITICAL", "HIGH"):
                    dst_targeted += 1

            if src_crit_high > 0:
                pts = min(45, src_crit_high * 20)
                score += pts
                reasons.append(f"Source of {src_crit_high} real Critical/High alert(s) (+{pts})")
            if src_med_low > 0:
                pts = min(20, src_med_low * 8)
                score += pts
                reasons.append(f"Source of {src_med_low} Medium/Low alert(s) (+{pts})")
            if dst_targeted > 0:
                pts = min(20, dst_targeted * 10)
                score += pts
                reasons.append(f"Targeted by {dst_targeted} Critical/High attack(s) (+{pts})")

        score = max(0, min(100, score))
        if score >= 70:
            level = "CRITICAL"
        elif score >= 45:
            level = "HIGH"
        elif score >= 20:
            level = "MODERATE"
        else:
            level = "LOW"

        if not reasons:
            reasons.append("Trusted asset with 0 active threat detections.")

        return {
            "risk_score": score,
            "risk_level": level,
            "summary": f"{level} ({score})",
            "reasons": reasons,
        }

    @staticmethod
    def _record_quarantine_audit_and_notif(action: str, mac: str, ip: str, result: str, details: str):
        try:
            from src.models.database import get_db
            get_db().insert_audit_log(action, f"{mac} ({ip})", result, details)
        except Exception:
            pass
        try:
            from src.core.notification_manager import get_notification_manager
            get_notification_manager().notify(
                severity="HIGH" if action == "QUARANTINE" else "MEDIUM",
                category="QUARANTINE",
                title=f"Endpoint {action.title()}: {ip or mac}",
                message=details,
                target_ip=ip,
            )
        except Exception:
            pass

    def block_device_safe(self, mac: str, router_manager: Any = None) -> Dict[str, Any]:
        """
        Safely attempt to block a device via authenticated router integration.
        Never fakes a block if router API support or authentication is missing.
        """
        norm_mac = mac.strip().lower()
        with self.lock:
            rec = self.discovered.get(norm_mac)
            if not rec:
                return {"ok": False, "blocked": False, "message": "Device not found."}
            ip = rec.get("ip", "")

        if router_manager is None:
            return {
                "ok": False,
                "blocked": False,
                "message": "Router Management is not initialized. Device was NOT blocked on the router.",
            }

        can_mod, reason = router_manager.can_modify_settings()
        if not can_mod:
            try:
                from src.models.database import get_db
                get_db().insert_audit_log(
                    "ROUTER_BLOCK",
                    f"{norm_mac} ({ip})",
                    "DENIED",
                    f"Safe block aborted: {reason}",
                )
            except Exception:
                pass
            return {
                "ok": False,
                "blocked": False,
                "message": f"Safe block aborted: {reason}. You can still mark this device as UNTRUSTED for monitoring.",
            }

        res = router_manager.block_mac(norm_mac, ip)
        try:
            from src.models.database import get_db
            get_db().insert_audit_log(
                "ROUTER_BLOCK",
                f"{norm_mac} ({ip})",
                "SUCCESS" if res.get("ok") else "FAILED",
                res.get("message", "Router block operation"),
            )
        except Exception:
            pass
        if res.get("ok"):
            with self.lock:
                if norm_mac in self.discovered:
                    self.discovered[norm_mac]["trust_status"] = "BLOCKED"
                    self._write_json(DISCOVERY_STATE_FILE, self.discovered)
                self._append_history(
                    "ROUTER_BLOCKED",
                    norm_mac,
                    ip,
                    rec.get("hostname", "-"),
                    rec.get("vendor", "Unknown"),
                    res.get("message", "Blocked via router integration"),
                )
        return res

    def get_history(self, limit: int = 200) -> List[Dict[str, Any]]:
        try:
            from src.models.database import get_db
            return get_db().query_device_history(limit=limit)
        except Exception:
            with self.lock:
                items = list(reversed(self.history))
            return items[:limit] if limit > 0 else items
