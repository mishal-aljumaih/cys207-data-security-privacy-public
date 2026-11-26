"""
Home-NIDS v2 - IP Geolocation Service
=====================================
Provides fast, cached IP geolocation and ASN/organization enrichment:
- Instant RFC1918 private, loopback, multicast, and link-local classification
- Built-in well-known public DNS, CDN, and cloud provider directory
- Non-blocking background HTTP lookup (ip-api.com) with persistent disk cache
- Zero blocking on the packet capture hot path
"""

import ipaddress
import json
import os
import threading
import time
import urllib.request
from typing import Dict, List, Optional, Any


class IPGeolocationService:
    """
    IP Geolocation & Network Intelligence Service.
    """

    # Built-in database for common external DNS, CDN, and test ranges
    KNOWN_PUBLIC_IPS: Dict[str, Dict[str, Any]] = {
        "8.8.8.8": {
            "country": "United States",
            "country_code": "US",
            "city": "Mountain View",
            "isp": "Google LLC",
            "org": "Google Public DNS",
            "service": "Google DNS",
            "lat": 37.386,
            "lon": -122.0838,
            "is_private": False,
        },
        "8.8.4.4": {
            "country": "United States",
            "country_code": "US",
            "city": "Mountain View",
            "isp": "Google LLC",
            "org": "Google Public DNS",
            "service": "Google DNS",
            "lat": 37.386,
            "lon": -122.0838,
            "is_private": False,
        },
        "1.1.1.1": {
            "country": "Australia",
            "country_code": "AU",
            "city": "Sydney",
            "isp": "Cloudflare, Inc.",
            "org": "APNIC and Cloudflare DNS Resolver",
            "service": "Cloudflare DNS",
            "lat": -33.8688,
            "lon": 151.2093,
            "is_private": False,
        },
        "1.0.0.1": {
            "country": "United States",
            "country_code": "US",
            "city": "San Francisco",
            "isp": "Cloudflare, Inc.",
            "org": "Cloudflare DNS",
            "service": "Cloudflare DNS",
            "lat": 37.7749,
            "lon": -122.4194,
            "is_private": False,
        },
        "9.9.9.9": {
            "country": "Switzerland",
            "country_code": "CH",
            "city": "Zurich",
            "isp": "Quad9",
            "org": "Quad9 Threat-Blocking DNS",
            "service": "Quad9 DNS",
            "lat": 47.3769,
            "lon": 8.5417,
            "is_private": False,
        },
        "208.67.222.222": {
            "country": "United States",
            "country_code": "US",
            "city": "San Jose",
            "isp": "Cisco OpenDNS",
            "org": "OpenDNS, LLC",
            "service": "Cisco OpenDNS",
            "lat": 37.3382,
            "lon": -121.8863,
            "is_private": False,
        },
    }

    # Pre-compiled CIDR directory for major global cloud & internet services
    # (pre-compiling ip_network objects at startup makes packet lookups much faster)
    _RAW_SERVICE_CIDRS = [
        ("Google / YouTube / Gmail / Drive", "Google LLC", "US", "United States", "Mountain View", [
            "142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19",
            "74.125.0.0/16", "173.194.0.0/16", "209.85.128.0/17",
            "216.239.32.0/19", "64.233.160.0/19", "108.177.0.0/17",
            "34.64.0.0/10", "35.184.0.0/13",
        ]),
        ("Microsoft / Outlook / OneDrive", "Microsoft Corporation", "US", "United States", "Redmond", [
            "13.64.0.0/11", "20.0.0.0/11", "40.64.0.0/10",
            "52.96.0.0/12", "104.40.0.0/13", "204.79.197.0/24",
            "157.55.0.0/16", "65.52.0.0/14",
        ]),
        ("Cloudflare CDN", "Cloudflare, Inc.", "US", "United States", "San Francisco", [
            "104.16.0.0/12", "172.64.0.0/13", "162.158.0.0/15", "198.41.128.0/17",
        ]),
        ("Meta / WhatsApp / Instagram", "Meta Platforms, Inc.", "US", "United States", "Menlo Park", [
            "31.13.24.0/21", "31.13.64.0/18", "157.240.0.0/16",
            "179.60.192.0/22", "185.60.216.0/22",
        ]),
        ("Amazon AWS", "Amazon.com, Inc.", "US", "United States", "Seattle", [
            "3.0.0.0/9", "18.128.0.0/9", "52.0.0.0/11", "54.144.0.0/12",
        ]),
        ("Apple / iCloud", "Apple Inc.", "US", "United States", "Cupertino", [
            "17.0.0.0/8",
        ]),
        ("GitHub", "GitHub, Inc.", "US", "United States", "San Francisco", [
            "140.82.112.0/20", "192.30.252.0/22", "185.199.108.0/22",
        ]),
        ("Discord", "Discord Inc.", "US", "United States", "San Francisco", [
            "162.159.128.0/17",
        ]),
        ("Zoom", "Zoom Video Communications", "US", "United States", "San Jose", [
            "170.114.0.0/16", "144.195.0.0/16",
        ]),
        ("Netflix", "Netflix, Inc.", "US", "United States", "Los Gatos", [
            "23.246.0.0/18", "45.57.0.0/17", "198.38.96.0/19",
        ]),
    ]
    SERVICE_CIDRS = [
        (svc, isp, cc, country, city, [ipaddress.ip_network(c) for c in cidrs])
        for svc, isp, cc, country, city, cidrs in _RAW_SERVICE_CIDRS
    ]

    DOMAIN_SERVICE_MAP = {
        "youtube.com": "YouTube",
        "youtu.be": "YouTube",
        "googlevideo.com": "YouTube",
        "ytimg.com": "YouTube",
        "mail.google.com": "Gmail",
        "gmail.com": "Gmail",
        "drive.google.com": "Google Drive",
        "docs.google.com": "Google Drive",
        "googleapis.com": "Google",
        "gstatic.com": "Google",
        "google.com": "Google",
        "outlook.com": "Outlook / M365",
        "outlook.office365.com": "Outlook / M365",
        "office.com": "Microsoft 365",
        "office365.com": "Microsoft 365",
        "live.com": "Microsoft Live",
        "onedrive.com": "OneDrive",
        "sharepoint.com": "OneDrive / SharePoint",
        "teams.microsoft.com": "Microsoft Teams",
        "microsoft.com": "Microsoft",
        "github.com": "GitHub",
        "githubusercontent.com": "GitHub",
        "whatsapp.net": "WhatsApp",
        "whatsapp.com": "WhatsApp",
        "instagram.com": "Instagram",
        "facebook.com": "Facebook",
        "fbcdn.net": "Meta CDN",
        "discord.com": "Discord",
        "discordapp.com": "Discord",
        "zoom.us": "Zoom",
        "netflix.com": "Netflix",
        "nflxvideo.net": "Netflix",
        "icloud.com": "Apple iCloud",
        "apple.com": "Apple",
        "cloudflare.com": "Cloudflare",
        "amazonaws.com": "Amazon AWS",
        "steampowered.com": "Steam",
        "steamstatic.com": "Steam",
    }

    MAX_CACHE_ENTRIES = 2000
    CACHE_TTL_SEC = 7 * 86400  # 7 days TTL for cached geolocation entries
    PLACEHOLDER_RETRY_SEC = 300.0  # Retry unenriched placeholder entries after 5 minutes

    def __init__(self, cache_file: Optional[str] = None, enable_remote_lookup: bool = True):
        root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.cache_file = cache_file or os.path.join(root_dir, "data", "geolocation.json")
        self.app_config_file = os.path.join(root_dir, "config", "app_config.json")
        self.enable_remote_lookup = enable_remote_lookup
        self.lock = threading.Lock()
        self.cache: Dict[str, Dict[str, Any]] = {}
        self._pending_lookups = set()
        self._load_cache()

    def _is_remote_lookup_allowed(self) -> bool:
        """Respect both instance flag and privacy policy setting in config/app_config.json."""
        if not self.enable_remote_lookup:
            return False
        if os.path.exists(self.app_config_file):
            try:
                with open(self.app_config_file, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                    if isinstance(cfg, dict) and "external_geoip_enabled" in cfg:
                        return bool(cfg["external_geoip_enabled"])
            except Exception:
                pass
        return True

    def _enforce_cache_bounds(self):
        while len(self.cache) > self.MAX_CACHE_ENTRIES:
            oldest_ip = next(iter(self.cache))
            self.cache.pop(oldest_ip, None)

    def _load_cache(self):
        """Load cached IP geolocation records from disk."""
        os.makedirs(os.path.dirname(self.cache_file), exist_ok=True)
        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        self.cache.update(data)
            except Exception:
                pass

    def _save_cache(self):
        """Persist IP geolocation cache to disk atomically."""
        try:
            from src.models.storage import _write_json as atomic_write_json
            atomic_write_json(self.cache_file, self.cache)
        except Exception:
            pass

    def _classify_special_ip(self, ip: str) -> Optional[Dict[str, Any]]:
        """Classify private, loopback, multicast, or link-local IP addresses."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return {
                "ip": ip,
                "country": "Unknown",
                "country_code": "UN",
                "city": "Invalid IP",
                "isp": "Unknown",
                "org": "Unrecognized Address",
                "lat": 0.0,
                "lon": 0.0,
                "is_private": True,
            }

        if addr.is_loopback:
            return {
                "ip": ip,
                "country": "Localhost",
                "country_code": "LO",
                "city": "Loopback Interface",
                "isp": "Local System",
                "org": "Loopback (127.0.0.0/8)",
                "lat": 0.0,
                "lon": 0.0,
                "is_private": True,
            }

        if addr.is_multicast:
            return {
                "ip": ip,
                "country": "Local Network",
                "country_code": "MC",
                "city": "Multicast Group",
                "isp": "LAN Multicast",
                "org": "Multicast Traffic",
                "lat": 0.0,
                "lon": 0.0,
                "is_private": True,
            }

        if addr.is_link_local:
            return {
                "ip": ip,
                "country": "Local Network",
                "country_code": "LL",
                "city": "Link-Local",
                "isp": "APIPA / Link-Local",
                "org": "Local Link Segment",
                "lat": 0.0,
                "lon": 0.0,
                "is_private": True,
            }

        is_rfc1918 = (
            addr in ipaddress.ip_network("10.0.0.0/8")
            or addr in ipaddress.ip_network("172.16.0.0/12")
            or addr in ipaddress.ip_network("192.168.0.0/16")
            if addr.version == 4
            else addr.is_private
        )
        if is_rfc1918:
            return {
                "ip": ip,
                "country": "Local Network (LAN)",
                "country_code": "LAN",
                "city": "Home Network",
                "isp": "Private RFC1918",
                "org": "Home-NIDS Local Subnet",
                "lat": 0.0,
                "lon": 0.0,
                "is_private": True,
            }

        return None

    def _infer_service_from_org(self, isp: str, org: str) -> str:
        """Infer global service/provider label from ISP or Org string."""
        text = f"{isp} {org}".lower()
        if "google" in text or "youtube" in text:
            return "Google / YouTube"
        if "microsoft" in text or "outlook" in text or "azure" in text:
            return "Microsoft / Outlook"
        if "cloudflare" in text:
            return "Cloudflare CDN"
        if "amazon" in text or "aws" in text:
            return "Amazon AWS"
        if "meta" in text or "facebook" in text or "whatsapp" in text:
            return "Meta / WhatsApp"
        if "apple" in text or "icloud" in text:
            return "Apple / iCloud"
        if "github" in text:
            return "GitHub"
        if "netflix" in text:
            return "Netflix"
        if "discord" in text:
            return "Discord"
        if "zoom" in text:
            return "Zoom"
        return org or isp or "Public Internet"

    def classify_service_from_domain(self, domain: str) -> Optional[str]:
        """Map a domain name (e.g., youtube.com, outlook.office365.com) to a service name."""
        if not domain:
            return None
        dom = domain.lower().rstrip(".")
        # Longest suffix match first (e.g. mail.google.com before google.com)
        for suffix in sorted(self.DOMAIN_SERVICE_MAP.keys(), key=len, reverse=True):
            if dom == suffix or dom.endswith("." + suffix):
                return self.DOMAIN_SERVICE_MAP[suffix]
        return None

    def record_dns_resolution(self, domain: str, ips: List[str]):
        """Correlate DNS-resolved public IPs with the exact global service name."""
        service = self.classify_service_from_domain(domain)
        if not service or not ips:
            return
        changed = False
        with self.lock:
            for ip in ips:
                if self._classify_special_ip(ip) is not None:
                    continue
                existing = self.cache.get(ip)
                if existing:
                    if existing.get("service") != service:
                        existing["service"] = service
                        existing["domain"] = domain
                        changed = True
                else:
                    cidr_match = self._classify_service_cidr(ip)
                    record = cidr_match or {
                        "ip": ip,
                        "country": "United States",
                        "country_code": "EXT",
                        "city": "Cloud Edge",
                        "isp": service,
                        "org": service,
                        "lat": 0.0,
                        "lon": 0.0,
                        "is_private": False,
                    }
                    record["service"] = service
                    record["domain"] = domain
                    record["updated_at"] = time.time()
                    self.cache[ip] = record
                    changed = True
            if changed:
                self._save_cache()

    def _classify_service_cidr(self, ip: str) -> Optional[Dict[str, Any]]:
        """Match an IP against built-in global cloud/service CIDR ranges."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version != 4:
            return None
        for svc, isp, cc, country, city, nets in self.SERVICE_CIDRS:
            if any(addr in net for net in nets):
                return {
                    "ip": ip,
                    "country": country,
                    "country_code": cc,
                    "city": city,
                    "isp": isp,
                    "org": svc,
                    "service": svc,
                    "lat": 0.0,
                    "lon": 0.0,
                    "is_private": False,
                    "updated_at": time.time(),
                }
        return None

    def _fetch_remote_async(self, ip: str):
        """Background thread worker to query ip-api.com without blocking capture."""
        try:
            url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,isp,org,query"
            req = urllib.request.Request(url, headers={"User-Agent": "Home-NIDS-v2.5/2.5"})
            with urllib.request.urlopen(req, timeout=2.5) as resp:
                payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if payload.get("status") == "success":
                    isp = payload.get("isp", "Unknown ISP")
                    org = payload.get("org", isp or "External Network")
                    with self.lock:
                        prev_service = self.cache.get(ip, {}).get("service")
                        prev_domain = self.cache.get(ip, {}).get("domain")
                        record = {
                            "ip": ip,
                            "country": payload.get("country", "Unknown"),
                            "country_code": payload.get("countryCode", "UN"),
                            "city": payload.get("city", "Unknown"),
                            "isp": isp,
                            "org": org,
                            "service": prev_service or self._infer_service_from_org(isp, org),
                            "lat": float(payload.get("lat", 0.0)),
                            "lon": float(payload.get("lon", 0.0)),
                            "is_private": False,
                            "updated_at": time.time(),
                        }
                        if prev_domain:
                            record["domain"] = prev_domain
                        self.cache[ip] = record
                        self._save_cache()
        except Exception:
            pass
        finally:
            with self.lock:
                self._pending_lookups.discard(ip)

    def get_location(self, ip: str) -> Dict[str, Any]:
        """
        Return geolocation metadata for `ip`.

        Always returns immediately from memory/known-table/RFC1918 classification,
        and schedules an asynchronous lookup for unseen public IPs.
        """
        if not ip:
            return {}

        # 1. Check special/local ranges
        special = self._classify_special_ip(ip)
        if special is not None:
            return special

        # 2. Check built-in well-known public IPs
        if ip in self.KNOWN_PUBLIC_IPS:
            entry = dict(self.KNOWN_PUBLIC_IPS[ip])
            entry["ip"] = ip
            with self.lock:
                if ip not in self.cache:
                    self.cache[ip] = entry
                    self._save_cache()
            return entry

        # 3. Check built-in global cloud/service CIDR directory (authoritative service label)
        cidr_match = self._classify_service_cidr(ip)

        # 4. Check cache (with 7-day TTL, service attribution backfill, and placeholder retry support)
        now = time.time()
        with self.lock:
            if ip in self.cache:
                cached = self.cache[ip]
                if cidr_match and (not cached.get("service") or cached.get("country_code") == "EXT"):
                    cached.update(cidr_match)
                elif not cached.get("service"):
                    cached["service"] = self._infer_service_from_org(
                        cached.get("isp", ""), cached.get("org", "")
                    )
                age = now - float(cached.get("updated_at", now))
                is_placeholder = cached.get("country_code") == "EXT" and cached.get("service") == "External Public IP"
                if age <= self.CACHE_TTL_SEC and not (is_placeholder and age >= self.PLACEHOLDER_RETRY_SEC and self._is_remote_lookup_allowed()):
                    return dict(cached)

        if cidr_match is not None:
            with self.lock:
                self.cache[ip] = cidr_match
                self._enforce_cache_bounds()
                self._save_cache()
            return dict(cidr_match)

        with self.lock:
            # Seed deterministic fallback record immediately so UI never blocks
            placeholder = {
                "ip": ip,
                "country": "External Network",
                "country_code": "EXT",
                "city": "Public Internet",
                "isp": "External Carrier",
                "org": "Public Routed IP",
                "service": "External Public IP",
                "lat": 0.0,
                "lon": 0.0,
                "is_private": False,
                "updated_at": now,
            }
            self.cache[ip] = placeholder
            self._enforce_cache_bounds()

            if self._is_remote_lookup_allowed() and ip not in self._pending_lookups:
                self._pending_lookups.add(ip)
                threading.Thread(
                    target=self._fetch_remote_async,
                    args=(ip,),
                    daemon=True,
                ).start()

            return dict(placeholder)

    def get_all_cached(self, include_private: bool = False) -> List[Dict[str, Any]]:
        """Return all cached geolocation records."""
        with self.lock:
            records = list(self.cache.values())
        if not include_private:
            records = [r for r in records if not r.get("is_private", False)]
        return records
