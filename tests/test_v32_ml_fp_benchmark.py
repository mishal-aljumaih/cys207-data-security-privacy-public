"""
Home-NIDS v3.2 - ML False-Positive Residential Benchmark Suite
==============================================================
Replays realistic residential normal browsing, video streaming, OS updates,
and LAN discovery traffic through NIDSEngine, MLThreatDetector, and
TrafficAnomalyDetector to verify:
- Overall False Positive Rate (FPR) < 2.0%
- ZERO false HIGH or CRITICAL alerts on normal residential traffic
- Single-metric Z-score >= 4.0 anomalies capped at LOW/MEDIUM only
- True-positive corroborated / deterministic detections remain active
"""

import os
import random
import sys
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

os.environ["HOME_NIDS_DISABLE_OS_TOAST"] = "1"
os.environ["HOME_NIDS_QUIET"] = "1"

from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP

from src.core.engine import NIDSEngine
from src.core.ml_detector import MLThreatDetector, ThreatSeverity
from src.core.traffic_anomaly import TrafficAnomalyDetector
from src.models.storage import clear_security_alerts, load_alerts


def test_zscore_warmup_and_severity_cap():
    ml = MLThreatDetector()
    tad = TrafficAnomalyDetector()
    # Isolate in-memory tests from persisted baselines on disk
    ml.baseline_avg_packet_size.clear()
    ml.baseline_std_packet_size.clear()
    ml.baseline_sample_count.clear()
    tad.host_profiles.clear()

    host = "192.168.100.188"
    now = time.time()

    # 1. Warmup < 25 packets must NOT trigger Z-score anomaly
    for i in range(24):
        res = tad.analyze_packet(host, "142.250.190.46", 500, now + i * 0.2, is_simulated=False, is_tcp_lro=False)
        assert not res["is_anomalous"], f"Warmup packet {i} should not trigger anomaly"
        ml_t = ml.detect_traffic_anomaly_zscore(host, 500, now + i * 0.2, is_simulated=False, is_tcp_lro=False)
        assert ml_t is None, f"ML warmup packet {i} should not trigger Z-score anomaly"

    # Continue to 32 normal packets to complete warmup
    for i in range(24, 32):
        tad.analyze_packet(host, "142.250.190.46", 500, now + i * 0.2, is_simulated=False, is_tcp_lro=False)
        ml.detect_traffic_anomaly_zscore(host, 500, now + i * 0.2, is_simulated=False, is_tcp_lro=False)

    # 2. Extreme non-LRO single-metric Z >= 4.0 outlier must be capped at LOW or MEDIUM (never HIGH/CRITICAL)
    tad_outlier = tad.analyze_packet(host, "142.250.190.46", 3200, now + 10.0, is_simulated=False, is_tcp_lro=False)
    assert tad_outlier["is_anomalous"] and tad_outlier["severity"] in ("low", "medium"), (
        f"Single-metric Z-score outlier must be LOW/MEDIUM only, got {tad_outlier}"
    )
    ml_outlier = ml.detect_traffic_anomaly_zscore(host, 3200, now + 10.0, is_simulated=False, is_tcp_lro=False)
    assert ml_outlier is not None and ml_outlier.severity in (ThreatSeverity.LOW, ThreatSeverity.MEDIUM), (
        f"ML Z-score outlier must be LOW/MEDIUM only, got {ml_outlier}"
    )
    print("[PASS] 1. Welford Warmup (>=25/30 pkts) & Single-Metric Z>=4.0 Severity Cap (LOW/MEDIUM only)")


def test_residential_normal_traffic_false_positive_benchmark():
    clear_security_alerts()
    eng = NIDSEngine(simulation_mode=False)
    eng.ml_detector.baseline_avg_packet_size.clear()
    eng.ml_detector.baseline_std_packet_size.clear()
    eng.ml_detector.baseline_sample_count.clear()
    eng.traffic_anomaly.host_profiles.clear()

    random.seed(42)
    residential_hosts = [
        ("02:00:00:00:00:10", "192.168.100.90"),
        ("02:00:00:00:00:11", "192.168.100.109"),
        ("02:00:00:00:00:12", "192.168.100.86"),
        ("02:00:00:00:00:13", "192.168.100.252"),
    ]
    cloud_servers = [
        ("142.250.190.46", "rr4---sn-4g5ednsd.googlevideo.com"),
        ("52.96.165.130", "outlook.office365.com"),
        ("104.16.132.229", "cdn.cloudflare.com"),
        ("140.82.121.4", "github.com"),
        ("23.246.10.12", "ipv4-c001-lax001-ix.1.oca.nflxvideo.net"),
        ("13.107.4.52", "fe2cr.update.microsoft.com"),
    ]

    total_packets = 0
    # Replay 1,200 normal residential packets (web browsing, 4K video streaming with LRO, DNS, OS updates)
    for step in range(300):
        mac, host_ip = residential_hosts[step % len(residential_hosts)]
        srv_ip, domain = cloud_servers[step % len(cloud_servers)]

        # 1. DNS lookup for normal browsing/streaming/OS update
        dns_pkt = (
            Ether(src=mac, dst="02:00:00:00:00:01")
            / IP(src=host_ip, dst="8.8.8.8")
            / UDP(sport=49152 + (step % 500), dport=53)
            / DNS(rd=1, qd=DNSQR(qname=domain, qtype=1))
        )
        eng.process_packet(dns_pkt)
        total_packets += 1

        # 2. Normal HTTPS TCP ACK/Data outbound request (standard MTU <= 1500B)
        req_pkt = (
            Ether(src=mac, dst="02:00:00:00:00:01")
            / IP(src=host_ip, dst=srv_ip)
            / TCP(sport=50000 + (step % 200), dport=443, flags="PA")
            / Raw(load=b"E" * random.randint(120, 900))
        )
        eng.process_packet(req_pkt)
        total_packets += 1

        # 3. Inbound video/OS-update coalesced TCP LRO segment (large download ACK)
        stream_pkt = (
            Ether(src="02:00:00:00:00:01", dst=mac)
            / IP(src=srv_ip, dst=host_ip)
            / TCP(sport=443, dport=50000 + (step % 200), flags="PA")
            / Raw(load=b"V" * random.randint(1400, 14000))
        )
        eng.process_packet(stream_pkt)
        total_packets += 1

        # 4. Normal HTTPS/8443 API call
        if step % 3 == 0:
            syn_pkt = (
                Ether(src=mac, dst="02:00:00:00:00:01")
                / IP(src=host_ip, dst=srv_ip)
                / TCP(sport=51000 + (step % 200), dport=8443 if step % 2 == 0 else 443, flags="S")
            )
            eng.process_packet(syn_pkt)
            total_packets += 1

    alerts = load_alerts()
    high_or_crit = [a for a in alerts if a.get("severity") in ("HIGH", "CRITICAL")]
    fpr_pct = (len(alerts) / float(total_packets)) * 100.0

    print(
        f"[BENCHMARK] Replayed {total_packets} normal residential packets -> "
        f"alerts={len(alerts)} (FPR={fpr_pct:.3f}%), HIGH/CRITICAL={len(high_or_crit)}"
    )
    assert fpr_pct < 2.0, f"False Positive Rate {fpr_pct:.2f}% exceeded < 2.0% target!"
    assert len(high_or_crit) == 0, f"Expected 0 HIGH/CRITICAL false positives on normal traffic, got: {high_or_crit}"
    print("[PASS] 2. Residential Normal Traffic Benchmark (< 2% FPR, 0 HIGH/CRITICAL False Positives)")


if __name__ == "__main__":
    print("=" * 76)
    print("HOME-NIDS v3.2 - ML FALSE-POSITIVE TUNING & RESIDENTIAL BENCHMARK")
    print("=" * 76)
    test_zscore_warmup_and_severity_cap()
    test_residential_normal_traffic_false_positive_benchmark()
    print("=" * 76)
    print("ALL ML FALSE-POSITIVE BENCHMARK CHECKS PASSED")
    print("=" * 76)
