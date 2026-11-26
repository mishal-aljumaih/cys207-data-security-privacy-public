"""
Home-NIDS v3.2 - Threat Intelligence & Reputation Service
=========================================================
Provides:
1. Local, zero-latency IP, CIDR, Domain, and TLS JA3 fingerprint reputation
   matching with explicit feed attribution, confidence scoring, and user-extensible
   IOC feeds (`config/threat_intel_feeds.json`).
2. Optional opt-in AbuseIPDB v2 API reputation lookup (`lookup_abuseipdb` /
   background enrichment), strictly gated behind
   `"external_threat_intel_enabled": false` in `config/app_config.json` with
   local disk caching (`data/abuseipdb_cache.json`) and rate-limit protection.
3. Per-flow cooldown deduplication (60s) so sustained connections to a flagged
   indicator do not flood the alert queue.
"""

import ipaddress
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
THREAT_INTEL_FILE = os.path.join(PROJECT_ROOT, "config", "threat_intel_feeds.json")
APP_CONFIG_FILE = os.path.join(PROJECT_ROOT, "config", "app_config.json")
ABUSEIPDB_CACHE_FILE = os.path.join(PROJECT_ROOT, "data", "abuseipdb_cache.json")

DEFAULT_FEEDS: Dict[str, Any] = {
    "version": "3.2.0",
    "updated_at": "2026-11-23T00:00:00",
    "malicious_ips": {
        "185.220.101.1": {
            "source": "Tor Exit / Abuse Feed",
            "category": "TOR_EXIT_SCANNER",
            "severity": "HIGH",
            "confidence": 0.90,
            "description": "Known Tor Exit & automated reconnaissance node",
        },
        "45.155.205.233": {
            "source": "Feodo Tracker / Abuse.ch",
            "category": "BOTNET_C2",
            "severity": "CRITICAL",
            "confidence": 0.96,
            "description": "Emotet / QakBot command-and-control server",
        },
        "193.142.146.35": {
            "source": "Abuse.ch URLhaus",
            "category": "MALWARE_DISTRIBUTION",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "description": "Known malware payload dropper host",
        },
        "89.248.165.1": {
            "source": "Internet Scanner Intelligence",
            "category": "MASS_SCANNER",
            "severity": "HIGH",
            "confidence": 0.88,
            "description": "Known bullet-proof mass port scanner",
        },
    },
    "malicious_cidrs": [
        {
            "cidr": "192.0.2.128/25",
            "source": "Spamhaus DROP / Threat Test Net",
            "category": "HIJACKED_NETBLOCK",
            "severity": "HIGH",
            "confidence": 0.92,
            "description": "Spamhaus DROP hijacked/malicious route block",
        },
        {
            "cidr": "198.51.100.200/29",
            "source": "Feodo Tracker C2 Subnet",
            "category": "BOTNET_C2_SUBNET",
            "severity": "CRITICAL",
            "confidence": 0.94,
            "description": "Active botnet C2 infrastructure subnet",
        },
    ],
    "malicious_domains": {
        "c2-exfil-payload.xyz": {
            "source": "Home-NIDS Threat Intel Feed",
            "category": "C2_EXFIL_DOMAIN",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "description": "Known command-and-control data exfiltration domain",
        },
        "exfil-c2-malware.xyz": {
            "source": "Abuse.ch URLhaus",
            "category": "MALWARE_C2_DOMAIN",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "description": "Known malware command-and-control domain",
        },
        "crypto-drainer-auth.top": {
            "source": "Phishing & Malware Intelligence",
            "category": "PHISHING_C2",
            "severity": "HIGH",
            "confidence": 0.90,
            "description": "Credential harvesting & phishing infrastructure",
        },
    },
    "malicious_ja3": {
        "e7d705a3286e19ea42f587b344ee6865": {
            "source": "Abuse.ch SSLBL / JA3 Feed",
            "category": "TOR_CLIENT_JA3",
            "severity": "HIGH",
            "confidence": 0.90,
            "description": "Known Tor client TLS ClientHello JA3 fingerprint",
        },
        "6734f37431670b3ab4292b8f60f29984": {
            "source": "Abuse.ch SSLBL / JA3 Feed",
            "category": "TRICKBOT_MALWARE_JA3",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "description": "TrickBot banking trojan / loader TLS ClientHello JA3 fingerprint",
        },
        "51c64c77e60f3980eea90869b68c58a8": {
            "source": "Abuse.ch SSLBL / JA3 Feed",
            "category": "DRIDEX_C2_JA3",
            "severity": "CRITICAL",
            "confidence": 0.94,
            "description": "Dridex / malware C2 beacon TLS ClientHello JA3 fingerprint",
        },
        "a0e9f5d64349fb13191bc781f81f42e1": {
            "source": "Salesforce JA3 / Red-Team Signatures",
            "category": "METASPLOIT_C2_JA3",
            "severity": "CRITICAL",
            "confidence": 0.93,
            "description": "Metasploit Meterpreter reverse_https TLS ClientHello JA3 fingerprint",
        },
        "72a589da586844d7f0818ce684948eea": {
            "source": "Abuse.ch SSLBL / JA3 Feed",
            "category": "COBALT_STRIKE_JA3",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "description": "Cobalt Strike Beacon HTTPS C2 TLS ClientHello JA3 fingerprint",
        },
        "b32309a26951912be7dba376398abc3b": {
            "source": "Abuse.ch SSLBL / JA3 Feed",
            "category": "EMOTET_C2_JA3",
            "severity": "CRITICAL",
            "confidence": 0.94,
            "description": "Emotet C2 communication TLS ClientHello JA3 fingerprint",
        },
    },
}


_LAN_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
]


def _is_private_or_special_ip(ip_str: str) -> bool:
    # skip local/private IPs so we don't waste API lookups on LAN addresses
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            return True
        return any(addr in net for net in _LAN_NETS if addr.version == net.version)
    except ValueError:
        return True


class ThreatIntelService:
    """Offline-capable IP, CIDR, Domain, JA3 & opt-in AbuseIPDB Threat Reputation Engine."""

    COOLDOWN_SEC = 60.0
    ABUSEIPDB_ENDPOINT = "https://api.abuseipdb.com/api/v2/check"
    ABUSEIPDB_CACHE_TTL_SEC = 24 * 3600
    ABUSEIPDB_MAX_CACHE_ENTRIES = 2000
    ABUSEIPDB_MIN_INTERVAL_SEC = 1.0
    ABUSEIPDB_MAX_CALLS_PER_HOUR = 60
    ABUSEIPDB_MAX_CALLS_PER_DAY = 900
    ABUSEIPDB_MIN_CONFIDENCE_SCORE = 50

    def __init__(
        self,
        feed_file: Optional[str] = None,
        app_config_file: Optional[str] = None,
        abuseipdb_cache_file: Optional[str] = None,
    ):
        self.feed_file = feed_file or THREAT_INTEL_FILE
        self.app_config_file = app_config_file or APP_CONFIG_FILE
        self.abuseipdb_cache_file = abuseipdb_cache_file or ABUSEIPDB_CACHE_FILE
        self.lock = threading.Lock()
        self.malicious_ips: Dict[str, Dict[str, Any]] = {}
        self.malicious_cidrs: List[Tuple[ipaddress._BaseNetwork, Dict[str, Any]]] = []
        self.malicious_domains: Dict[str, Dict[str, Any]] = {}
        self.malicious_ja3: Dict[str, Dict[str, Any]] = {}
        self._cooldown_map: Dict[str, float] = {}
        self._file_mtime: float = -1.0

        # AbuseIPDB opt-in state (disabled by default via app_config.json)
        self._abuseipdb_cache: Dict[str, Dict[str, Any]] = {}
        self._abuseipdb_pending: set = set()
        self._abuseipdb_call_timestamps: List[float] = []
        self._abuseipdb_last_call_ts: float = 0.0

        self._ensure_and_load_feeds()
        self._load_abuseipdb_cache()

    def _ensure_and_load_feeds(self):
        os.makedirs(os.path.dirname(self.feed_file), exist_ok=True)
        if not os.path.exists(self.feed_file):
            try:
                from src.models.storage import _write_json
                _write_json(self.feed_file, DEFAULT_FEEDS)
            except Exception:
                pass
        self.reload_if_changed(force=True)

    def _load_abuseipdb_cache(self):
        if os.path.exists(self.abuseipdb_cache_file):
            try:
                with open(self.abuseipdb_cache_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        with self.lock:
                            self._abuseipdb_cache.update(data)
            except Exception:
                pass

    def _save_abuseipdb_cache(self):
        try:
            from src.models.storage import _write_json
            with self.lock:
                while len(self._abuseipdb_cache) > self.ABUSEIPDB_MAX_CACHE_ENTRIES:
                    oldest = next(iter(self._abuseipdb_cache))
                    self._abuseipdb_cache.pop(oldest, None)
                snapshot = dict(self._abuseipdb_cache)
            _write_json(self.abuseipdb_cache_file, snapshot)
        except Exception:
            pass

    def _get_external_ti_settings(self) -> Tuple[bool, str]:
        """Return (external_threat_intel_enabled, api_key) from config/app_config.json."""
        enabled = False
        api_key = str(os.environ.get("ABUSEIPDB_API_KEY", "") or "").strip()
        if os.path.exists(self.app_config_file):
            try:
                with open(self.app_config_file, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                    if isinstance(cfg, dict):
                        enabled = bool(cfg.get("external_threat_intel_enabled", False))
                        cfg_key = str(cfg.get("abuseipdb_api_key", "") or "").strip()
                        if cfg_key:
                            api_key = cfg_key
            except Exception:
                pass
        return enabled, api_key

    def is_external_intel_enabled(self) -> bool:
        enabled, api_key = self._get_external_ti_settings()
        return bool(enabled and api_key)

    def _check_and_reserve_rate_limit(self) -> Tuple[bool, str]:
        """Enforce min interval, hourly cap, and daily cap for AbuseIPDB v2 API calls."""
        now = time.time()
        with self.lock:
            if (now - self._abuseipdb_last_call_ts) < self.ABUSEIPDB_MIN_INTERVAL_SEC:
                return False, "rate_limit_min_interval"
            self._abuseipdb_call_timestamps = [
                ts for ts in self._abuseipdb_call_timestamps if (now - ts) < 86400.0
            ]
            hour_calls = sum(1 for ts in self._abuseipdb_call_timestamps if (now - ts) < 3600.0)
            if hour_calls >= self.ABUSEIPDB_MAX_CALLS_PER_HOUR:
                return False, "rate_limit_hourly_cap"
            if len(self._abuseipdb_call_timestamps) >= self.ABUSEIPDB_MAX_CALLS_PER_DAY:
                return False, "rate_limit_daily_cap"
            self._abuseipdb_last_call_ts = now
            self._abuseipdb_call_timestamps.append(now)
            return True, "ok"

    def reload_if_changed(self, force: bool = False):
        try:
            mtime = os.path.getmtime(self.feed_file) if os.path.exists(self.feed_file) else 0.0
        except OSError:
            mtime = 0.0
        if not force and mtime == self._file_mtime and self.malicious_ips:
            return

        data = dict(DEFAULT_FEEDS)
        if os.path.exists(self.feed_file):
            try:
                with open(self.feed_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, dict):
                        data = loaded
            except Exception:
                pass

        ips = dict(DEFAULT_FEEDS["malicious_ips"])
        ips.update(data.get("malicious_ips", {}))

        domains = {k.lower(): v for k, v in DEFAULT_FEEDS["malicious_domains"].items()}
        for k, v in data.get("malicious_domains", {}).items():
            domains[str(k).lower().rstrip(".")] = v

        ja3_map = {k.lower(): v for k, v in DEFAULT_FEEDS.get("malicious_ja3", {}).items()}
        for k, v in data.get("malicious_ja3", {}).items():
            ja3_map[str(k).strip().lower()] = v

        cidrs_raw = list(DEFAULT_FEEDS["malicious_cidrs"])
        seen_cidrs = {c["cidr"] for c in cidrs_raw}
        for c_item in data.get("malicious_cidrs", []):
            if isinstance(c_item, dict) and c_item.get("cidr") not in seen_cidrs:
                cidrs_raw.append(c_item)

        compiled_cidrs: List[Tuple[ipaddress._BaseNetwork, Dict[str, Any]]] = []
        for item in cidrs_raw:
            try:
                net = ipaddress.ip_network(item["cidr"], strict=False)
                compiled_cidrs.append((net, item))
            except Exception:
                pass

        with self.lock:
            self.malicious_ips = ips
            self.malicious_domains = domains
            self.malicious_cidrs = compiled_cidrs
            self.malicious_ja3 = ja3_map
            self._file_mtime = mtime

    def lookup_abuseipdb(self, ip: str, force_refresh: bool = False) -> Optional[Dict[str, Any]]:
        """
        Query AbuseIPDB v2 `/api/v2/check` for a public IP if enabled in config/app_config.json.
        Respects offline-by-default privacy gate, disk cache TTL, and rate-limit protection.
        """
        if not ip or _is_private_or_special_ip(ip):
            return None

        enabled, api_key = self._get_external_ti_settings()
        if not enabled or not api_key:
            return None

        now = time.time()
        if not force_refresh:
            with self.lock:
                cached = self._abuseipdb_cache.get(ip)
                if cached and (now - float(cached.get("checked_at", 0.0))) < self.ABUSEIPDB_CACHE_TTL_SEC:
                    return dict(cached)

        allowed, _reason = self._check_and_reserve_rate_limit()
        if not allowed:
            with self.lock:
                cached = self._abuseipdb_cache.get(ip)
                return dict(cached) if cached else None

        try:
            query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
            url = f"{self.ABUSEIPDB_ENDPOINT}?{query}"
            req = urllib.request.Request(
                url,
                headers={
                    "Key": api_key,
                    "Accept": "application/json",
                    "User-Agent": "Home-NIDS/3.2",
                },
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=3.5) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
                payload = json.loads(raw)
                data = payload.get("data") if isinstance(payload, dict) else None
                if isinstance(data, dict):
                    record = {
                        "ip": ip,
                        "abuseConfidenceScore": int(data.get("abuseConfidenceScore", 0)),
                        "totalReports": int(data.get("totalReports", 0)),
                        "countryCode": str(data.get("countryCode", "") or ""),
                        "isp": str(data.get("isp", "") or ""),
                        "usageType": str(data.get("usageType", "") or ""),
                        "isTor": bool(data.get("isTor", False)),
                        "checked_at": time.time(),
                        "source": "AbuseIPDB v2",
                    }
                    with self.lock:
                        self._abuseipdb_cache[ip] = record
                    self._save_abuseipdb_cache()
                    return dict(record)
        except Exception:
            pass
        return None

    def _fetch_abuseipdb_async(self, ip: str):
        try:
            self.lookup_abuseipdb(ip, force_refresh=False)
        finally:
            with self.lock:
                self._abuseipdb_pending.discard(ip)

    def _abuseipdb_record_to_hit(self, ip: str, rec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        score = int(rec.get("abuseConfidenceScore", 0))
        if score < self.ABUSEIPDB_MIN_CONFIDENCE_SCORE:
            return None
        sev = "CRITICAL" if score >= 85 else "HIGH"
        reports = int(rec.get("totalReports", 0))
        return {
            "source": "AbuseIPDB v2",
            "category": "ABUSEIPDB_REPUTATION",
            "severity": sev,
            "confidence": round(min(1.0, score / 100.0), 2),
            "description": (
                f"AbuseIPDB confidence {score}% ({reports} reports"
                + (", Tor exit" if rec.get("isTor") else "")
                + f", ISP: {rec.get('isp') or 'Unknown'})"
            ),
            "indicator": ip,
            "indicator_type": "ABUSEIPDB_IP",
            "abuseipdb_score": score,
            "abuseipdb_reports": reports,
        }

    def check_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        if not ip:
            return None
        self.reload_if_changed()
        with self.lock:
            if ip in self.malicious_ips:
                hit = dict(self.malicious_ips[ip])
                hit["indicator"] = ip
                hit["indicator_type"] = "IP"
                return hit
            try:
                addr = ipaddress.ip_address(ip)
                if any(addr in net for net in _LAN_NETS if addr.version == net.version):
                    return None
                for net, meta in self.malicious_cidrs:
                    if addr.version == net.version and addr in net:
                        hit = dict(meta)
                        hit["indicator"] = f"{ip} (in {meta['cidr']})"
                        hit["indicator_type"] = "CIDR"
                        return hit
            except ValueError:
                return None

            # Check cached AbuseIPDB v2 reputation (only when enabled)
            now = time.time()
            cached_ab = self._abuseipdb_cache.get(ip)
            ab_fresh = bool(cached_ab and (now - float(cached_ab.get("checked_at", 0.0))) < self.ABUSEIPDB_CACHE_TTL_SEC)

        enabled, api_key = self._get_external_ti_settings()
        if enabled and api_key:
            if ab_fresh and cached_ab is not None:
                ab_hit = self._abuseipdb_record_to_hit(ip, cached_ab)
                if ab_hit:
                    return ab_hit
            elif not _is_private_or_special_ip(ip):
                with self.lock:
                    if ip not in self._abuseipdb_pending:
                        self._abuseipdb_pending.add(ip)
                        threading.Thread(
                            target=self._fetch_abuseipdb_async,
                            args=(ip,),
                            daemon=True,
                        ).start()

        return None

    def check_domain(self, domain: str) -> Optional[Dict[str, Any]]:
        if not domain:
            return None
        self.reload_if_changed()
        dom = domain.strip().lower().rstrip(".")
        with self.lock:
            if dom in self.malicious_domains:
                hit = dict(self.malicious_domains[dom])
                hit["indicator"] = dom
                hit["indicator_type"] = "DOMAIN"
                return hit
            for bad_dom, meta in self.malicious_domains.items():
                if dom.endswith("." + bad_dom):
                    hit = dict(meta)
                    hit["indicator"] = f"{dom} (*.{bad_dom})"
                    hit["indicator_type"] = "DOMAIN"
                    return hit
        return None

    def check_ja3(self, ja3_hash: str) -> Optional[Dict[str, Any]]:
        """Match a computed TLS ClientHello MD5 JA3 fingerprint against known malicious JA3 feeds."""
        if not ja3_hash:
            return None
        self.reload_if_changed()
        norm = ja3_hash.strip().lower()
        with self.lock:
            if norm in self.malicious_ja3:
                hit = dict(self.malicious_ja3[norm])
                hit["indicator"] = norm
                hit["indicator_type"] = "JA3"
                return hit
        return None

    def check_packet_indicators(
        self,
        src_ip: str,
        dst_ip: str,
        dns_domain: Optional[str] = None,
        ja3_hash: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Check packet source IP, destination IP, DNS domain, and TLS JA3 fingerprint
        against Threat Intel feeds. Applies a 60s per-flow cooldown.
        """
        match = (
            self.check_ip(src_ip)
            or self.check_ip(dst_ip)
            or (self.check_domain(dns_domain) if dns_domain else None)
            or (self.check_ja3(ja3_hash) if ja3_hash else None)
        )
        if not match:
            return None

        now = time.time()
        ckey = f"{src_ip}|{dst_ip}|{match.get('indicator')}"
        with self.lock:
            last_ts = self._cooldown_map.get(ckey, 0.0)
            if (now - last_ts) < self.COOLDOWN_SEC:
                return None
            if len(self._cooldown_map) >= 500:
                oldest = next(iter(self._cooldown_map))
                self._cooldown_map.pop(oldest, None)
            self._cooldown_map[ckey] = now

        return match

    def add_custom_indicator(
        self,
        indicator: str,
        indicator_type: str = "IP",
        source: str = "Custom Local IOC",
        category: str = "CUSTOM_BLOCKLIST",
        severity: str = "HIGH",
        description: str = "Operator-added threat indicator",
    ) -> bool:
        ind = indicator.strip()
        if not ind:
            return False
        data = dict(DEFAULT_FEEDS)
        if os.path.exists(self.feed_file):
            try:
                with open(self.feed_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, dict):
                        data = loaded
            except Exception:
                pass

        entry = {
            "source": source,
            "category": category,
            "severity": severity.upper(),
            "confidence": 0.95,
            "description": description,
        }
        itype = indicator_type.upper()
        if itype == "DOMAIN":
            data.setdefault("malicious_domains", {})[ind.lower().rstrip(".")] = entry
        elif itype == "JA3":
            data.setdefault("malicious_ja3", {})[ind.lower()] = entry
        elif itype == "CIDR" or "/" in ind:
            data.setdefault("malicious_cidrs", []).append({"cidr": ind, **entry})
        else:
            data.setdefault("malicious_ips", {})[ind] = entry

        from src.models.storage import _write_json
        _write_json(self.feed_file, data)
        self.reload_if_changed(force=True)
        return True


_ti_instance: Optional[ThreatIntelService] = None
_ti_lock = threading.Lock()


def get_threat_intel() -> ThreatIntelService:
    global _ti_instance
    if _ti_instance is None:
        with _ti_lock:
            if _ti_instance is None:
                _ti_instance = ThreatIntelService()
    return _ti_instance
