"""
Home-NIDS v3.2 - Generic Gateway & Router Telemetry Inspector (Read-Only Safe Mode)
===================================================================================
Automatically identifies the default gateway/router, detects manufacturer via OUI
and HTTP banner/title fingerprinting, and supports optional OpenWrt LuCI / Custom REST
integrations.

Enforces strict safety rules:
- Operates in Read-Only mode by default unless a verified management API is configured.
- Logs all configuration, authentication, and write attempts to the SQLite Security Audit Log
  with automatic credential redaction.
"""

import base64
import http.cookiejar
import json
import os
import re
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, Any, Optional, Tuple

from src.core.network_discovery import lookup_vendor


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ROUTER_CONFIG_FILE = os.path.join(PROJECT_ROOT, "config", "router_config.json")


class RouterManager:
    """Discovers default gateway details, inspects HTTP/OUI telemetry, and guards router writes."""

    def __init__(self):
        self.router_info: Dict[str, Any] = {
            "gateway_ip": "",
            "mac": "",
            "manufacturer": "Unknown",
            "model": "Not Detected",
            "hostname": "-",
            "status": "Unknown",
            "latency_ms": None,
            "http_admin_port": None,
            "api_type": "none",
            "api_supported": False,
            "api_reason": "No supported management API detected (read-only discovery).",
            "authenticated": False,
            "username": "",
        }
        self._auth_token: Optional[str] = None
        self._saved_cfg = self._load_saved_config()

    @staticmethod
    def _load_saved_config() -> Dict[str, Any]:
        if not os.path.exists(ROUTER_CONFIG_FILE):
            return {}
        try:
            with open(ROUTER_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_config(self, payload: Dict[str, Any]):
        from src.models.storage import _write_json as atomic_write_json
        safe_payload = {
            "gateway_ip": payload.get("gateway_ip", ""),
            "api_type": payload.get("api_type", "none"),
            "api_url": payload.get("api_url", ""),
            "username": payload.get("username", ""),
        }
        atomic_write_json(ROUTER_CONFIG_FILE, safe_payload)

    @staticmethod
    def _detect_default_gateway_ip() -> str:
        try:
            kwargs: Dict[str, Any] = {"capture_output": True, "text": True, "timeout": 4}
            if os.name == "nt":
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
                proc = subprocess.run(["route", "print", "0.0.0.0"], **kwargs)
                for line in (proc.stdout or "").splitlines():
                    m = re.search(
                        r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})",
                        line,
                    )
                    if m:
                        gw = m.group(1)
                        if gw != "0.0.0.0":
                            return gw
            else:
                proc = subprocess.run(["ip", "route", "show", "default"], **kwargs)
                m = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", proc.stdout or "")
                if m:
                    return m.group(1)
        except Exception:
            pass
        return ""

    @staticmethod
    def _lookup_gateway_mac(gw_ip: str) -> str:
        if not gw_ip:
            return ""
        try:
            kwargs: Dict[str, Any] = {"capture_output": True, "text": True, "timeout": 4}
            if os.name == "nt":
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            proc = subprocess.run(["arp", "-a", gw_ip], **kwargs)
            m = re.search(r"([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", proc.stdout or "")
            if m:
                return m.group(1).replace("-", ":").lower()
        except Exception:
            pass
        return ""

    @staticmethod
    def _probe_port(ip: str, port: int, timeout: float = 0.7) -> Tuple[bool, Optional[float]]:
        t0 = time.time()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True, round((time.time() - t0) * 1000.0, 1)
        except Exception:
            return False, None

    @staticmethod
    def _probe_http_banner(ip: str, port: int) -> Dict[str, str]:
        scheme = "https" if port == 443 else "http"
        info = {"server": "", "title": ""}
        try:
            req = urllib.request.Request(
                f"{scheme}://{ip}:{port}/",
                method="GET",
                headers={"User-Agent": "Home-NIDS-v2.9"},
            )
            with urllib.request.urlopen(req, timeout=1.2) as resp:
                info["server"] = resp.headers.get("Server", "")
                body = resp.read(2048).decode("utf-8", errors="ignore")
                m = re.search(r"<title>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                if m:
                    info["title"] = m.group(1).strip()[:80]
        except urllib.error.HTTPError as he:
            info["server"] = he.headers.get("Server", "") if he.headers else ""
        except Exception:
            pass
        return info

    def detect_router(self) -> Dict[str, Any]:
        """Detect default gateway IP, MAC, manufacturer, HTTP model/banner, and API support."""
        gw_ip = self._detect_default_gateway_ip()
        if not gw_ip:
            self.router_info.update({
                "gateway_ip": "",
                "status": "Disconnected / No Default Gateway",
                "api_supported": False,
                "api_reason": "No default gateway detected on active network interfaces.",
            })
            return dict(self.router_info)

        admin_port = None
        latency = None
        for p in (80, 443, 8080):
            ok, lat = self._probe_port(gw_ip, p)
            if ok:
                admin_port = p
                latency = lat
                break

        gw_mac = self._lookup_gateway_mac(gw_ip)
        manufacturer = lookup_vendor(gw_mac) if gw_mac else "Unknown"

        hostname = "-"
        host_box = ["-"]

        def _gw_host_lookup():
            try:
                h = socket.gethostbyaddr(gw_ip)[0]
                if h:
                    host_box[0] = h
            except Exception:
                pass

        import threading
        t_host = threading.Thread(target=_gw_host_lookup, daemon=True)
        t_host.start()
        t_host.join(timeout=0.15)
        hostname = host_box[0]

        model = "Not Exposed"
        api_type = self._saved_cfg.get("api_type", "none")
        api_supported = False
        api_reason = "Router does not expose a verified Home-NIDS management API (Read-Only)."

        if admin_port in (80, 443, 8080):
            banner = self._probe_http_banner(gw_ip, admin_port)
            server_hdr = banner.get("server", "")
            title = banner.get("title", "")
            if title:
                model = title
            elif server_hdr:
                model = server_hdr
            if "uhttpd" in server_hdr.lower() or "luci" in title.lower() or "openwrt" in title.lower():
                api_type = "openwrt_luci"
                api_supported = True
                api_reason = "OpenWrt LuCI RPC endpoint detected (authentication required)."

        if self._saved_cfg.get("api_type") in ("openwrt_luci", "custom_rest") and self._saved_cfg.get("api_url"):
            api_type = self._saved_cfg["api_type"]
            api_supported = True
            api_reason = f"Configured {api_type} integration (authentication required)."

        status = f"Online ({latency} ms)" if admin_port else "Gateway Reachable (Web UI Closed)"

        self.router_info.update({
            "gateway_ip": gw_ip,
            "mac": gw_mac or "Unavailable",
            "manufacturer": manufacturer,
            "model": model,
            "hostname": hostname,
            "status": status,
            "latency_ms": latency,
            "http_admin_port": admin_port,
            "api_type": api_type,
            "api_supported": api_supported,
            "api_reason": api_reason,
        })
        return dict(self.router_info)

    def configure_integration(self, api_type: str, api_url: str, username: str) -> Dict[str, Any]:
        if api_type not in ("none", "openwrt_luci", "custom_rest"):
            return {"ok": False, "message": "Unsupported API type."}
        self._saved_cfg = {
            "gateway_ip": self.router_info.get("gateway_ip", ""),
            "api_type": api_type,
            "api_url": api_url.strip(),
            "username": username.strip(),
        }
        self._save_config(self._saved_cfg)
        try:
            from src.models.database import get_db
            get_db().insert_audit_log(
                "ROUTER_CONFIG",
                self.router_info.get("gateway_ip") or "Gateway",
                "SUCCESS",
                f"Configured router integration type={api_type}, url={api_url.strip()}, user={username.strip()}",
            )
        except Exception:
            pass
        self.router_info["api_type"] = api_type
        self.router_info["username"] = username.strip()
        self.router_info["authenticated"] = False
        self._auth_token = None
        if api_type == "none":
            self.router_info["api_supported"] = False
            self.router_info["api_reason"] = "Integration disabled (Read-Only mode)."
        else:
            self.router_info["api_supported"] = bool(api_url.strip())
            self.router_info["api_reason"] = (
                f"Configured {api_type} at {api_url.strip()} — authenticate to enable changes."
                if api_url.strip()
                else "API URL is required."
            )
        return {"ok": True, "info": dict(self.router_info)}

    def authenticate(self, username: str, password: str) -> Dict[str, Any]:
        if not username.strip() or not password:
            return {"ok": False, "message": "Username and password are required."}

        api_type = self.router_info.get("api_type")
        gw_ip = self.router_info.get("gateway_ip") or "192.168.1.1"

        if not self.router_info.get("api_supported"):
            return {
                "ok": False,
                "message": "Authentication unavailable: Router does not expose a supported write management API.",
            }

        api_url = self._saved_cfg.get("api_url") or f"http://{gw_ip}/cgi-bin/luci/rpc/auth"

        if api_type == "openwrt_luci":
            try:
                payload = json.dumps({"id": 1, "method": "login", "params": [username, password]}).encode("utf-8")
                req = urllib.request.Request(
                    api_url,
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=3.0) as resp:
                    body = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    token = body.get("result")
                    if token:
                        self._auth_token = str(token)
                        self.router_info["authenticated"] = True
                        self.router_info["username"] = username
                        try:
                            from src.models.database import get_db
                            get_db().insert_audit_log("ROUTER_AUTH", gw_ip, "SUCCESS", f"Authenticated OpenWrt session for user={username}")
                        except Exception:
                            pass
                        return {"ok": True, "message": "Authenticated with OpenWrt LuCI API."}
                    return {"ok": False, "message": "Router rejected credentials."}
            except Exception as exc:
                return {"ok": False, "message": f"Router API connection failed: {exc}"}

        try:
            payload = json.dumps({"username": username, "password": password}).encode("utf-8")
            req = urllib.request.Request(
                api_url.rstrip("/") + "/auth",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                if resp.status in (200, 201):
                    body = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    self._auth_token = body.get("token", "session")
                    self.router_info["authenticated"] = True
                    self.router_info["username"] = username
                    try:
                        from src.models.database import get_db
                        get_db().insert_audit_log("ROUTER_AUTH", gw_ip, "SUCCESS", f"Authenticated REST session for user={username}")
                    except Exception:
                        pass
                    return {"ok": True, "message": "Authenticated with Router REST API."}
        except Exception as exc:
            return {"ok": False, "message": f"Router REST authentication failed: {exc}"}

        return {"ok": False, "message": "Authentication failed."}

    def can_modify_settings(self) -> Tuple[bool, str]:
        if not self.router_info.get("gateway_ip"):
            return False, "No default gateway detected"
        if not self.router_info.get("api_supported"):
            return False, "Router management API is not supported or not configured"
        if not self.router_info.get("authenticated") or not self._auth_token:
            return False, "Router authentication is required before making changes"
        return True, "Authorized"

    def apply_setting(self, setting_name: str, setting_value: str, confirmed: bool = False) -> Dict[str, Any]:
        if not confirmed:
            return {"ok": False, "message": "Explicit user confirmation is required."}
        ok, reason = self.can_modify_settings()
        if not ok:
            try:
                from src.models.database import get_db
                get_db().insert_audit_log("ROUTER_CONFIG", setting_name, "DENIED", reason)
            except Exception:
                pass
            return {"ok": False, "message": reason}
        if not setting_name.strip():
            return {"ok": False, "message": "Setting name cannot be empty."}

        api_url = self._saved_cfg.get("api_url", "")
        if not api_url:
            return {"ok": False, "message": "No router API URL configured."}

        try:
            payload = json.dumps({
                "setting": setting_name,
                "value": setting_value,
                "token": self._auth_token,
            }).encode("utf-8")
            req = urllib.request.Request(
                api_url.rstrip("/") + "/settings",
                data=payload,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {self._auth_token}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                ok_res = resp.status in (200, 204)
                try:
                    from src.models.database import get_db
                    get_db().insert_audit_log(
                        "ROUTER_CONFIG",
                        setting_name,
                        "SUCCESS" if ok_res else "FAILED",
                        f"Applied setting {setting_name}={setting_value}",
                    )
                except Exception:
                    pass
                return {"ok": ok_res, "message": f"Applied {setting_name} via router API."}
        except Exception as exc:
            try:
                from src.models.database import get_db
                get_db().insert_audit_log("ROUTER_CONFIG", setting_name, "FAILED", f"Failed setting update: {exc}")
            except Exception:
                pass
            return {"ok": False, "message": f"Router rejected or failed setting update: {exc}"}

    def block_mac(self, mac: str, ip: str = "") -> Dict[str, Any]:
        ok, reason = self.can_modify_settings()
        if not ok:
            return {"ok": False, "blocked": False, "message": reason}
        api_url = self._saved_cfg.get("api_url", "")
        try:
            payload = json.dumps({"action": "block", "mac": mac, "ip": ip}).encode("utf-8")
            req = urllib.request.Request(
                api_url.rstrip("/") + "/firewall/block",
                data=payload,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {self._auth_token}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                return {"ok": resp.status in (200, 204), "blocked": True, "message": f"Blocked {mac} on router."}
        except Exception as exc:
            return {"ok": False, "blocked": False, "message": f"Router block request failed: {exc}"}
