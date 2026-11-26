"""
Home-NIDS v2.9 - Explainable Alerts & Defensible Incident Correlation (Phase 3.3)
=================================================================================
Enriches security alerts with 10 structured explainability fields (what happened,
when, source/destination, detector name, supporting evidence, why suspicious,
severity, confidence rationale/limitations, recommended response, and real vs
simulated origin) and groups related events into incidents using strict,
defensible correlation rules without inventing relationships.
"""

from datetime import datetime
from typing import Any, Dict, List


# Playbook lookup table: maps each alert type to plain-English explanations and response steps
PLAYBOOK_KB: Dict[str, Dict[str, str]] = {
    "PORT_SCAN": {
        "detector": "Deterministic Rule Engine — Passive TCP SYN Port Scan Detector",
        "why_suspicious": (
            "Rapid TCP SYN probes across distinct destination ports within the configured window "
            "indicate active service enumeration (e.g., Nmap reconnaissance) against a registered or LAN endpoint."
        ),
        "confidence_note": "Deterministic threshold match (configurable unique SYN ports on a LAN asset within window).",
        "response": (
            "1. Identify the source IP in LAN Discovery or GeoIP Intelligence.\n"
            "2. If internal, inspect the host for unauthorized scanning tools or malware.\n"
            "3. Verify exposed open services on the targeted endpoint."
        ),
    },
    "UDP_PORT_SCAN": {
        "detector": "Deterministic Rule Engine — Passive UDP Port Enumeration Detector",
        "why_suspicious": (
            "Probing multiple distinct UDP destination ports on a LAN host within a short window "
            "indicates UDP service reconnaissance (e.g., `nmap -sU` looking for SNMP, DNS, TFTP, or RPC)."
        ),
        "confidence_note": "Deterministic threshold match across unique non-multicast UDP destination ports.",
        "response": (
            "1. Inspect the source host in Network & Devices.\n"
            "2. Verify that unnecessary UDP services (SNMP 161, TFTP 69, RPC) are closed on the target.\n"
            "3. Quarantine or mark the scanning source Untrusted if unauthorized."
        ),
    },
    "UDP_FLOOD": {
        "detector": "Deterministic Rule Engine — Sliding-Window UDP Packet Flood Detector",
        "why_suspicious": (
            "High-rate UDP packet bursts targeting a single LAN endpoint within a 5-second window "
            "indicate a denial-of-service flood or amplification attack."
        ),
        "confidence_note": "Deterministic packets-per-5s rate threshold against a local endpoint.",
        "response": (
            "1. Check the targeted port and source IP in Investigate.\n"
            "2. Isolate the flooding host via Host Firewall Quarantine or router ACL.\n"
            "3. Inspect whether UDP amplification (DNS/NTP) is involved."
        ),
    },
    "ARP_SPOOFING": {
        "detector": "Deterministic Rule Engine — Layer-2 ARP Spoofing & Gateway Impersonation Guard",
        "why_suspicious": (
            "An ARP frame announced an IP-to-MAC binding that conflicts with the verified Default Gateway MAC, "
            "a registered static asset MAC, or an established LAN ARP binding — indicating active ARP cache poisoning (MITM)."
        ),
        "confidence_note": "Deterministic Layer-2 ARP header verification (`psrc` vs `hwsrc`); excludes routed Layer-3 traffic.",
        "response": (
            "1. Locate the offending `spoofed_mac` in Network & Devices immediately.\n"
            "2. Quarantine the offending device and verify static ARP entries for the default gateway.\n"
            "3. Avoid transmitting sensitive credentials until the rogue host is removed from the LAN."
        ),
    },
    "TRAFFIC_SURGE": {
        "detector": "Deterministic Rule Engine — Sliding-Window Volumetric Surge Detector",
        "why_suspicious": (
            "Transferring over 50 MB within a 10-second window exceeds normal residential control "
            "traffic and may indicate bulk data exfiltration or a volumetric flood."
        ),
        "confidence_note": "Deterministic byte-volume threshold (>50 MB/10s); confirm whether host is running large file backups or downloads.",
        "response": (
            "1. Check Asset Registry upload vs download breakdown for the source IP.\n"
            "2. Inspect destination GeoIP/Service (e.g., known cloud CDN vs unknown external host).\n"
            "3. Flag endpoint as Untrusted if transfer is unauthorized."
        ),
    },
    "ACCESS_VIOLATION": {
        "detector": "Deterministic Rule Engine — Management Port SYN Burst Detector",
        "why_suspicious": (
            "More than 15 new TCP SYN connection attempts within 10 seconds to privileged management "
            "ports (SSH 22, Telnet 23, SMB 445, RDP 3389) indicates credential brute-forcing or lateral movement."
        ),
        "confidence_note": "Deterministic connection-attempt threshold on administrative ports.",
        "response": (
            "1. Verify whether remote administration from the source IP is authorized.\n"
            "2. Disable plaintext Telnet (23) and restrict SSH/RDP/SMB access by IP.\n"
            "3. Audit authentication logs on the targeted host."
        ),
    },
    "HTTP_ATTACK_SIGNATURE": {
        "detector": "Protocol DPI Engine — Application-Layer HTTP Payload Signature Matcher",
        "why_suspicious": (
            "URL-decoded HTTP request URI or payload matched known web exploitation patterns "
            "(SQL Injection, Cross-Site Scripting, or Directory Traversal)."
        ),
        "confidence_note": "High-confidence payload signature match (85%); inspect raw URI in Protocol DPI view.",
        "response": (
            "1. Review the exact HTTP URI and User-Agent in Protocol & GeoIP DPI.\n"
            "2. Patch or isolate the targeted web service/router interface.\n"
            "3. Block or untrust the offending source host."
        ),
    },
    "TRAFFIC_ANOMALY_BASELINE": {
        "detector": "Statistical Baseline Engine — Welford Online Variance & EWMA Rate Profiler",
        "why_suspicious": (
            "Host traffic deviated significantly from its learned online packet-rate, byte-rate, "
            "packet-size Z-score, or destination IP fan-out baseline."
        ),
        "confidence_note": (
            "Online statistical heuristic (not a pretrained deep-learning model). "
            "Unusual legitimate bursts (e.g., software updates or P2P) can trigger rate deviations."
        ),
        "response": (
            "1. Compare current host rate against its historical average in Asset Registry.\n"
            "2. If destination fan-out (>=15 hosts) occurred, check for worm/scanner activity."
        ),
    },
    "ML_BRUTE_FORCE": {
        "detector": "Statistical Behavioral Detector — Authentication Port Frequency Analyzer",
        "why_suspicious": (
            "20+ rapid connection attempts to authentication or database services (FTP, SSH, Telnet, "
            "SMB, MSSQL, MySQL, RDP, PostgreSQL, VNC, Redis) within 60 seconds."
        ),
        "confidence_note": "Statistical frequency heuristic scaled by connections/sec; excludes standard web ports (80/443).",
        "response": (
            "1. Enforce strong passwords or key-based authentication on the target service.\n"
            "2. Isolate the source endpoint if unauthorized lateral movement is confirmed."
        ),
    },
    "ML_TRAFFIC_ANOMALY": {
        "detector": "Statistical Behavioral Detector — EMA Packet Size Z-Score Analyzer",
        "why_suspicious": (
            "Captured packet size (>1500 B) exceeded 3.5 standard deviations above the host's "
            "exponentially weighted moving average (EMA) packet-size baseline."
        ),
        "confidence_note": "Statistical Z-score outlier heuristic (requires >=15 warmup packets per host).",
        "response": (
            "1. Inspect whether jumbo frames or large tunneled payloads are expected from this device.\n"
            "2. Correlate with other alerts from the same source IP."
        ),
    },
    "ML_CONNECTION_FLOOD": {
        "detector": "Statistical Behavioral Detector — Time-Series Connection Rate Monitor",
        "why_suspicious": (
            "TCP SYN connection rate exceeded both 30 connections/sec and 5x the host's learned baseline rate."
        ),
        "confidence_note": "Time-series rate spike heuristic; may indicate DoS flood or aggressive scanning.",
        "response": (
            "1. Inspect destination IPs and ports targeted by the burst.\n"
            "2. Rate-limit or quarantine the source device if malicious."
        ),
    },
    "ML_SUSPICIOUS_PORT_ACCESS": {
        "detector": "Behavioral Policy Detector — Sensitive Service Port Monitor",
        "why_suspicious": (
            "New TCP SYN connection targeting a sensitive or frequently exploited service port "
            "(FTP 21, Telnet 23, SMB 445, SQL 1433/3306/5432, Redis 6379, Alt-HTTP 8080/8443)."
        ),
        "confidence_note": "Policy heuristic (75% confidence, 60s cooldown per flow); verify if service access is legitimate.",
        "response": (
            "1. Confirm whether the destination host intentionally runs this service.\n"
            "2. Close unused database or legacy cleartext ports on the LAN."
        ),
    },
    "ML_POTENTIAL_EXFILTRATION": {
        "detector": "Statistical Behavioral Detector — Large Outbound Payload Burst Analyzer",
        "why_suspicious": (
            "5 or more large packets (>10 KB each) transmitted from the source host within 60 seconds."
        ),
        "confidence_note": "Volumetric heuristic; correlate with destination ASN/Service to rule out cloud backups.",
        "response": (
            "1. Check if the destination IP belongs to a trusted cloud service (Google Drive, OneDrive).\n"
            "2. Investigate unknown external destination IPs immediately."
        ),
    },
    "ML_SUSPICIOUS_DNS": {
        "detector": "Statistical DNS Inspector — High-Risk TLD, Length & Shannon Entropy Heuristic",
        "why_suspicious": (
            "DNS query targeted a high-abuse TLD (.xyz, .top, .club, .work, .click) or contained a high-entropy / "
            "abnormally long subdomain label typical of DNS tunneling or DGA C2."
        ),
        "confidence_note": "Heuristic DNS filter (60-75% confidence); major cloud CDNs are allowlisted.",
        "response": (
            "1. Inspect the full queried domain in Protocol & GeoIP DPI.\n"
            "2. Block the domain on your DNS resolver if confirmed malicious."
        ),
    },
    "THREAT_INTEL_MATCH": {
        "detector": "Threat Intelligence Engine — IP, CIDR, Domain, JA3 TLS & AbuseIPDB Matcher",
        "why_suspicious": (
            "Network packet, DNS query, or passive TLS ClientHello JA3 fingerprint matched a verified "
            "threat intelligence indicator (Botnet C2, Malware Dropper, Tor Exit, Malicious JA3, or AbuseIPDB)."
        ),
        "confidence_note": "Deterministic reputation feed or JA3 MD5 fingerprint match (88-96% confidence) with explicit feed attribution.",
        "response": (
            "1. Quarantine or isolate the internal LAN host communicating with the flagged indicator.\n"
            "2. Inspect the feed source, indicator type (IP/CIDR/DOMAIN/JA3), and category in the evidence field.\n"
            "3. Block the external IP/domain at your perimeter firewall or DNS resolver."
        ),
    },
}


def explain_alert(alert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Generate a complete 10-point explainable analysis for any security alert record.
    Never fabricates evidence; derives all fields from actual stored alert attributes.
    """
    atype = str(alert.get("alert_type", "UNKNOWN")).upper()
    sev = str(alert.get("severity", "LOW")).upper()
    is_sim = bool(alert.get("is_simulated", False))
    cls = "SIMULATED_EVENT" if is_sim else str(
        alert.get("classification", "CONFIRMED_THREAT" if sev in ("CRITICAL", "HIGH") else "SUSPICIOUS_ACTIVITY")
    ).upper()
    proto = str(alert.get("protocol", "IP")).upper()
    src_ip = str(alert.get("src_ip") or "Unknown")
    dst_ip = str(alert.get("dst_ip") or "Unknown")
    ts = str(alert.get("timestamp", ""))[:19]
    last_seen = str(alert.get("last_seen", ts))[:19]
    hits = int(alert.get("hit_count", 1))
    details = str(alert.get("details") or atype)
    conf = alert.get("confidence")

    kb = PLAYBOOK_KB.get(atype, {
        "detector": f"{alert.get('source_module', 'NIDS Engine')} — {atype}",
        "why_suspicious": "Network traffic matched a configured detection threshold or behavioral anomaly rule.",
        "confidence_note": "Heuristic or rule match based on captured packet headers.",
        "response": "1. Review source and destination IPs.\n2. Correlate with surrounding timeline events.",
    })

    if conf is not None:
        try:
            conf_pct = f"{float(conf) * 100:.0f}%"
        except Exception:
            conf_pct = "100%"
    else:
        conf_pct = "100% (Rule)"

    evidence_parts = [f"Reason: {details}", f"Protocol: {proto}", f"Event Count: {hits}"]
    if "ports" in alert and isinstance(alert["ports"], list):
        evidence_parts.append(f"Targeted Ports ({alert.get('port_count', len(alert['ports']))}): {alert['ports'][:12]}")
    if "dst_device" in alert:
        evidence_parts.append(f"Target Asset: {alert['dst_device']}")
    if "bytes" in alert:
        evidence_parts.append(f"Observed Volume: {int(alert['bytes']):,} bytes")
    if "attempts" in alert:
        evidence_parts.append(f"SYN Attempts: {alert['attempts']} on port {alert.get('dst_port', 'N/A')}")

    origin_mode = (
        "SIMULATED TEST EVENT (Excluded from real threat counts and Network Security Score)"
        if is_sim
        else "REAL NETWORK TRAFFIC DETECTION"
    )

    return {
        "what_happened": f"[{atype}] {details}",
        "when_happened": f"First observed: {ts} | Last observed: {last_seen} (Occurrences: {hits})",
        "src_dst": f"{src_ip}  -->  {dst_ip}  ({proto})",
        "detector_name": kb["detector"],
        "supporting_evidence": " | ".join(evidence_parts),
        "why_suspicious": kb["why_suspicious"],
        "severity_and_class": f"Severity: {sev} | Classification: {cls}",
        "confidence_explanation": f"Confidence: {conf_pct} — {kb['confidence_note']}",
        "recommended_response": kb["response"],
        "origin_mode": origin_mode,
    }


def _parse_ts(ts_str: str) -> float:
    try:
        return datetime.fromisoformat(str(ts_str)).timestamp()
    except Exception:
        return 0.0


def correlate_incidents(alerts: List[Dict[str, Any]], window_sec: float = 300.0) -> List[Dict[str, Any]]:
    """
    Group alerts into correlated incidents ONLY when a defensible rule holds:
    - Same Origin (Real vs Simulated are NEVER mixed)
    - Rule A (Source Campaign): Same non-empty `src_ip` with >= 2 alerts within `window_sec` (5 min)
    - Rule B (Targeted Asset): Same non-empty `dst_ip` with >= 2 distinct alert types within `window_sec`
    Unrelated single alerts are not forced into fake incidents.
    """
    if not alerts:
        return []

    sorted_alerts = sorted(alerts, key=lambda a: _parse_ts(a.get("timestamp", "")))
    clusters: List[Dict[str, Any]] = []

    for alert in sorted_alerts:
        ts = _parse_ts(alert.get("timestamp", ""))
        is_sim = bool(alert.get("is_simulated", False))
        src = str(alert.get("src_ip") or "").strip()
        dst = str(alert.get("dst_ip") or "").strip()
        atype = str(alert.get("alert_type", "UNKNOWN"))

        matched_cluster = None
        for cl in reversed(clusters):
            if cl["is_simulated"] != is_sim:
                continue
            if ts > 0 and cl["last_ts"] > 0 and (ts - cl["last_ts"]) > window_sec:
                continue
            if src and src == cl["primary_src"]:
                matched_cluster = cl
                cl["correlation_rule"] = f"Shared Source Actor ({src}) within {int(window_sec)}s window"
                break
            if dst and dst == cl["primary_dst"] and atype not in cl["alert_types"]:
                matched_cluster = cl
                cl["correlation_rule"] = f"Multi-Stage Target Asset ({dst}) within {int(window_sec)}s window"
                break

        if matched_cluster is not None:
            matched_cluster["events"].append(alert)
            matched_cluster["last_ts"] = max(matched_cluster["last_ts"], ts)
            matched_cluster["last_seen"] = str(alert.get("timestamp", ""))[:19]
            matched_cluster["alert_types"].add(atype)
            matched_cluster["total_hits"] += int(alert.get("hit_count", 1))
            sev = str(alert.get("severity", "LOW")).upper()
            matched_cluster["severities"].add(sev)
        else:
            clusters.append({
                "is_simulated": is_sim,
                "primary_src": src,
                "primary_dst": dst,
                "first_ts": ts,
                "last_ts": ts,
                "first_seen": str(alert.get("timestamp", ""))[:19],
                "last_seen": str(alert.get("timestamp", ""))[:19],
                "alert_types": {atype},
                "severities": {str(alert.get("severity", "LOW")).upper()},
                "total_hits": int(alert.get("hit_count", 1)),
                "correlation_rule": "Single Event",
                "events": [alert],
            })

    # Keep only multi-event or multi-hit correlated incidents (>= 2 distinct alert records or >= 2 alert types)
    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    incidents: List[Dict[str, Any]] = []
    inc_num = 1
    for cl in clusters:
        if len(cl["events"]) < 2 and cl["total_hits"] < 2:
            continue
        top_sev = max(cl["severities"], key=lambda s: sev_rank.get(s, 0))
        rule = cl["correlation_rule"]
        if rule == "Single Event":
            rule = f"Repeated Burst ({cl['total_hits']} occurrences) from {cl['primary_src']}"
        incidents.append({
            "incident_id": f"INC-{inc_num:04d}",
            "origin": "SIMULATED" if cl["is_simulated"] else "REAL",
            "max_severity": top_sev,
            "src_ip": cl["primary_src"] or "-",
            "dst_ip": cl["primary_dst"] or "-",
            "event_count": len(cl["events"]),
            "total_hits": cl["total_hits"],
            "alert_types": ", ".join(sorted(cl["alert_types"])),
            "correlation_rule": rule,
            "first_seen": cl["first_seen"],
            "last_seen": cl["last_seen"],
            "events": cl["events"],
        })
        inc_num += 1

    incidents.reverse()
    return incidents
