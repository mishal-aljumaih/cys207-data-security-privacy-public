"""
Home-NIDS v3.1 - Protocol Deep Packet Inspection & Credential Redaction Engine
==============================================================================
Deep packet inspection for:
- HTTP/HTTPS request analysis (with sensitive query-parameter redaction)
- FTP command monitoring (with automatic PASS password redaction)
- DNS query categorization
- Bounded in-memory per-IP protocol statistics (`MAX_TRACKED_HOSTS = 500`)
"""

from collections import defaultdict
from dataclasses import dataclass, field
import re
from typing import Any, Dict, List, Optional
from urllib.parse import unquote_plus

from scapy.all import DNS, DNSQR, Raw, TCP, UDP

from src.core.tls_fingerprint import parse_tls_client_hello

_SENSITIVE_PARAM_KEYS = {
    "password", "passwd", "pwd", "pass", "secret", "token", "api_key",
    "apikey", "access_token", "auth", "session", "sessionid", "jwt", "key",
}
_SENSITIVE_URL_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|pass|secret|token|api_key|apikey|access_token|auth|jwt)=([^&\s]+)"
)


def redact_sensitive_url_or_query(text: str) -> str:
    """Redact credentials, tokens, or API keys in HTTP URLs before persistence."""
    # replace passwords/tokens in query strings so we don't save real secrets to disk
    if not text:
        return ""
    return _SENSITIVE_URL_RE.sub(r"\1=[REDACTED]", str(text))


@dataclass
class ProtocolInfo:
    """Information extracted from packet protocol analysis."""
    type: str
    version: str
    source_ip: str
    destination_ip: str
    port: int

    http_method: Optional[str] = None
    http_url: Optional[str] = None
    http_host: Optional[str] = None
    http_user_agent: Optional[str] = None
    http_status_code: Optional[int] = None

    ftp_command: Optional[str] = None
    ftp_argument: Optional[str] = None
    ftp_response: Optional[str] = None

    dns_query_type: Optional[str] = None
    dns_record_type: Optional[str] = None
    dns_domain: Optional[str] = None

    tls_version: Optional[str] = None
    tls_sni: Optional[str] = None
    ja3_hash: Optional[str] = None
    ja3_string: Optional[str] = None

    suspicious_alerts: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "type": self.type,
            "version": self.version,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "port": self.port,
        }

        if self.http_method or self.http_status_code:
            result["http"] = {
                "method": self.http_method,
                "url": self.http_url,
                "host": self.http_host,
                "user_agent": self.http_user_agent[:100] if self.http_user_agent else None,
                "status_code": self.http_status_code,
            }

        if self.ftp_command or self.ftp_response:
            result["ftp"] = {
                "command": self.ftp_command,
                "argument": self.ftp_argument,
                "response": self.ftp_response,
            }

        if self.dns_domain or self.dns_query_type:
            result["dns"] = {
                "domain": self.dns_domain,
                "query_type": self.dns_query_type,
                "record_type": self.dns_record_type,
            }

        if self.ja3_hash:
            result["tls"] = {
                "tls_version": self.tls_version,
                "sni": self.tls_sni,
                "ja3_hash": self.ja3_hash,
                "ja3_string": self.ja3_string,
            }

        if self.suspicious_alerts:
            result["suspicious_alerts"] = list(self.suspicious_alerts)

        return result

    def get(self, key: str, default: Any = None) -> Any:
        d = self.to_dict()
        if key in d:
            return d[key]
        return getattr(self, key, default)

    def __getitem__(self, key: str) -> Any:
        d = self.to_dict()
        if key in d:
            return d[key]
        return getattr(self, key)


class ProtocolAnalyzer:
    """Deep packet inspection engine for HTTP, FTP, and DNS protocols."""

    MAX_TRACKED_HOSTS = 500
    MAX_SUSPICIOUS_PER_HOST = 50

    PROTOCOL_PORTS = {
        80: "HTTP",
        8080: "HTTP",
        443: "HTTPS",
        8443: "HTTPS",
        21: "FTP",
        22: "SSH",
        23: "TELNET",
        25: "SMTP",
        53: "DNS",
        110: "POP3",
        143: "IMAP",
        445: "SMB",
        993: "IMAPS",
        995: "POP3S",
        3389: "RDP",
    }

    HTTP_METHODS = {
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS",
        "PATCH", "CONNECT", "TRACE",
    }

    SUSPICIOUS_HTTP_PATTERNS = [
        r"<script[^>]*>",   # XSS attempt
        r"javascript:",     # JavaScript injection
        r"on\w+\s*=",       # Event handler injection
        r"\.\./",           # Path traversal
        r"%00",             # Null byte injection
        r"union\s+select",  # SQL injection
        r"<iframe[^>]*>",   # Iframe injection
    ]

    FTP_COMMANDS = {
        "USER": "Authentication - username request",
        "PASS": "Authentication - password transmission",
        "RETR": "File retrieval (potential data exfiltration)",
        "STOR": "File storage (data upload)",
        "DELE": "Delete file",
        "LIST": "Directory listing",
        "NLST": "Name list request",
        "CWD": "Change working directory",
        "PWD": "Print working directory",
        "REIN": "Reinitialize connection",
        "QUIT": "Close connection",
    }

    def __init__(self):
        self.http_sessions: Dict[str, Dict] = {}
        self.ip_stats: Dict[str, Dict[str, Any]] = {}
        self.global_counts: Dict[str, int] = defaultdict(int)

    def _get_ip_stat(self, src_ip: str) -> Dict[str, Any]:
        if src_ip not in self.ip_stats:
            while len(self.ip_stats) >= self.MAX_TRACKED_HOSTS:
                oldest = next(iter(self.ip_stats))
                self.ip_stats.pop(oldest, None)
            self.ip_stats[src_ip] = {
                "http_requests": 0,
                "ftp_connections": 0,
                "dns_queries": 0,
                "suspicious_activities": [],
            }
        return self.ip_stats[src_ip]

    def _extract_raw_data(self, packet) -> Optional[bytes]:
        try:
            if Raw in packet:
                return bytes(packet[Raw].load)
        except Exception:
            pass
        return None

    def analyze_packet(
        self,
        packet,
        src_ip: str,
        dst_ip: str,
    ) -> Optional[ProtocolInfo]:
        info = ProtocolInfo(
            type="UNKNOWN",
            version="1.0",
            source_ip=src_ip,
            destination_ip=dst_ip,
            port=0,
        )

        if TCP in packet:
            dport = int(packet[TCP].dport)
            sport = int(packet[TCP].sport)
            proto_type = self.PROTOCOL_PORTS.get(dport) or self.PROTOCOL_PORTS.get(sport) or "TCP"
            info.type = proto_type
            info.port = dport if dport in self.PROTOCOL_PORTS else (sport if sport in self.PROTOCOL_PORTS else dport)

            raw_data = self._extract_raw_data(packet)
            if raw_data:
                if info.type == "HTTP" or raw_data[:4].upper() in (b"GET ", b"POST", b"PUT ", b"HEAD", b"HTTP"):
                    info.type = "HTTP"
                    http_info = self.analyze_http(raw_data, src_ip, dst_ip)
                    if http_info:
                        stat = self._get_ip_stat(src_ip)
                        stat["http_requests"] += 1
                        suspicious = self.detect_suspicious_http(http_info)
                        if suspicious:
                            info.suspicious_alerts.extend(suspicious)
                            stat["suspicious_activities"].extend(suspicious)
                            stat["suspicious_activities"] = stat["suspicious_activities"][-self.MAX_SUSPICIOUS_PER_HOST:]

                        info.http_method = http_info.get("method")
                        info.http_url = redact_sensitive_url_or_query(http_info.get("full_url") or http_info.get("url") or "")
                        info.http_host = http_info.get("host")
                        info.http_user_agent = http_info.get("user_agent")
                        info.http_status_code = http_info.get("status_code")

                elif info.type == "FTP":
                    ftp_info = self.analyze_ftp(raw_data, src_ip, dst_ip)
                    if ftp_info:
                        info.ftp_command = ftp_info.get("command")
                        info.ftp_argument = ftp_info.get("argument")
                        info.ftp_response = ftp_info.get("response_message")
                        stat = self._get_ip_stat(src_ip)
                        stat["ftp_connections"] += 1

                else:
                    tls_info = parse_tls_client_hello(raw_data)
                    if tls_info:
                        if info.type in ("TCP", "UNKNOWN"):
                            info.type = "HTTPS" if (dport in (443, 8443) or sport in (443, 8443)) else "TLS"
                        info.tls_version = tls_info.get("tls_version")
                        info.tls_sni = tls_info.get("sni")
                        info.ja3_hash = tls_info.get("ja3_hash")
                        info.ja3_string = tls_info.get("ja3_string")
                        stat = self._get_ip_stat(src_ip)
                        stat["tls_handshakes"] = stat.get("tls_handshakes", 0) + 1

        elif UDP in packet:
            dport = int(packet[UDP].dport)
            sport = int(packet[UDP].sport)
            proto_type = self.PROTOCOL_PORTS.get(dport) or self.PROTOCOL_PORTS.get(sport) or "UDP"
            info.type = proto_type
            info.port = dport if dport in self.PROTOCOL_PORTS else (sport if sport in self.PROTOCOL_PORTS else dport)

            if info.type == "DNS" or DNS in packet:
                info.type = "DNS"
                dns_info = self.analyze_dns(packet, src_ip, dst_ip)
                if dns_info:
                    info.dns_domain = dns_info.get("query_domain")
                    info.dns_query_type = dns_info.get("query_type")
                    stat = self._get_ip_stat(src_ip)
                    stat["dns_queries"] += 1

        self.global_counts[info.type] += 1
        return info

    def analyze_http(
        self,
        raw_data: bytes,
        src_ip: str,
        dst_ip: str,
    ) -> Optional[Dict[str, Any]]:
        try:
            text = raw_data.decode("utf-8", errors="ignore")
            lines = text.split("\r\n")[:15]
            result: Dict[str, Any] = {}

            for line in lines:
                parts = line.split()
                if len(parts) >= 2 and parts[0].upper() in self.HTTP_METHODS:
                    method = parts[0].upper()
                    url_path = parts[1] if len(parts) > 1 else "/"
                    result["method"] = method

                    parsed_url = self._parse_url(url_path)
                    result["url"] = parsed_url.get("path")
                    result["full_url"] = redact_sensitive_url_or_query(url_path)
                    result["query_params"] = parsed_url.get("params", {})
                    result["raw_query_params"] = parsed_url.get("raw_params", {})

                elif len(parts) >= 2 and parts[0].upper().startswith("HTTP/"):
                    try:
                        result["status_code"] = int(parts[1])
                    except ValueError:
                        pass
                elif len(parts) >= 2 and parts[0].isdigit():
                    try:
                        result["status_code"] = int(parts[0])
                    except ValueError:
                        pass

            for line in lines[1:]:
                if ":" in line:
                    key, value = line.split(":", 1)
                    key = key.strip().lower()
                    value = value.strip()

                    if key == "host":
                        result["host"] = value
                    elif key in ("user-agent", "useragent"):
                        result["user_agent"] = value
                    elif key in ("referer", "referrer"):
                        result["referer"] = redact_sensitive_url_or_query(value)

            return result if result else None
        except Exception:
            return None

    def _parse_url(self, url_path: str) -> Dict[str, Any]:
        """Parse URL path into components and redact sensitive query parameter values."""
        result: Dict[str, Any] = {"path": url_path}

        if "?" in url_path:
            result["path"] = url_path.split("?")[0]
            params_str = url_path.split("?", 1)[1]
            safe_params: Dict[str, str] = {}
            raw_params: Dict[str, str] = {}
            for param in params_str.split("&"):
                if "=" in param:
                    key, value = param.split("=", 1)
                    raw_params[key] = value
                    if key.strip().lower() in _SENSITIVE_PARAM_KEYS:
                        safe_params[key] = "[REDACTED]"
                    else:
                        safe_params[key] = redact_sensitive_url_or_query(value)
            result["params"] = safe_params
            result["raw_params"] = raw_params

        return result

    def analyze_ftp(
        self,
        raw_data: bytes,
        src_ip: str,
        dst_ip: str,
    ) -> Optional[Dict[str, Any]]:
        """Analyze FTP traffic and automatically redact cleartext PASS arguments."""
        try:
            text = raw_data.decode("ascii", errors="ignore")
            lines = text.split("\r\n")[:6]
            result: Dict[str, Any] = {}

            for i, line in enumerate(lines):
                if not line.strip():
                    continue

                parts = line.split()
                if len(parts) >= 1 and parts[0].upper() in self.FTP_COMMANDS:
                    cmd = parts[0].upper()
                    result["command"] = cmd
                    if len(parts) > 1:
                        result["argument"] = "[REDACTED]" if cmd == "PASS" else parts[1]

                    if i + 1 < len(lines):
                        response_line = lines[i + 1]
                        match = re.match(r"(\d{3})\s+(.+)", response_line)
                        if match:
                            result["response_code"] = int(match.group(1))
                            result["response_message"] = match.group(2)

            return result if result else None
        except Exception:
            return None

    def analyze_dns(
        self,
        packet,
        src_ip: str,
        dst_ip: str,
    ) -> Optional[Dict[str, Any]]:
        try:
            if UDP not in packet:
                return None
            if packet[UDP].dport != 53 and packet[UDP].sport != 53:
                return None

            result: Dict[str, Any] = {
                "query_domain": None,
                "query_type": None,
                "response_records": [],
            }

            if DNS in packet and DNSQR in packet:
                qr = packet[DNSQR]
                raw_qname = qr.qname
                qname = raw_qname.decode("utf-8", errors="ignore") if isinstance(raw_qname, bytes) else str(raw_qname)
                result["query_domain"] = qname.rstrip(".")

                qtype_map = {
                    1: "A",
                    2: "NS",
                    5: "CNAME",
                    6: "SOA",
                    12: "PTR",
                    15: "MX",
                    16: "TXT",
                    28: "AAAA",
                    33: "SRV",
                }
                qtype_val = getattr(qr, "qtype", 1)
                result["query_type"] = qtype_map.get(qtype_val, f"TYPE_{qtype_val}")

            return result if result.get("query_domain") else None
        except Exception:
            return None

    def detect_suspicious_http(self, http_info: Dict[str, Any]) -> List[str]:
        """Detect suspicious SQLi/XSS/Path-Traversal patterns in HTTP requests."""
        alerts: List[str] = []
        if not http_info:
            return alerts

        url = http_info.get("url", "") or ""
        # Inspect raw_query_params for attack signatures before redaction
        params_str = str(http_info.get("raw_query_params") or http_info.get("query_params") or "")
        full_target = unquote_plus(f"{url}?{params_str}")

        for pattern in self.SUSPICIOUS_HTTP_PATTERNS:
            if re.search(pattern, full_target, re.IGNORECASE):
                alerts.append(f"Suspicious pattern detected: {pattern}")

        user_agent = http_info.get("user_agent", "") or ""
        if "method" in http_info and (not user_agent or len(user_agent) < 6):
            alerts.append("Empty or suspicious User-Agent")

        return alerts

    def get_protocol_summary(self, src_ip: Optional[str] = None) -> Dict[str, Any]:
        if src_ip:
            return dict(self.ip_stats.get(src_ip, {
                "http_requests": 0,
                "ftp_connections": 0,
                "dns_queries": 0,
                "suspicious_activities": [],
            }))
        return dict(self.global_counts)
