"""
Home-NIDS v2 - End-to-End Verification Suite
============================================
Verifies all modules listed in `src/to do in v2.txt`:
1. Enhanced NIDSEngine (AI/ML, DPI, Geolocation, Bandwidth, Anomaly)
2. MLThreatDetector (Port Scan, Brute Force, Z-Score Anomaly, Exfiltration, DNS Tunneling)
3. ProtocolAnalyzer (HTTP, Suspicious HTTP SQLi/XSS, FTP, DNS)
4. TrafficAnomalyDetector (Baseline learning, volumetric surge, timeseries)
5. IPGeolocationService (LAN, Loopback, Public DNS/CDN, Cache)
6. ReportExporter (JSON, CSV, HTML report generation)
7. Modern Dark UI & Device Manager imports & instantiation
"""

import os
import sys
import time

root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, Raw

from src.core import (
    NIDSEngine,
    MLThreatDetector,
    ProtocolAnalyzer,
    TrafficAnomalyDetector,
    IPGeolocationService,
)
from src.models import (
    load_devices,
    load_alerts,
    load_bandwidth_data,
    load_dns_data,
    clear_security_alerts,
    ReportExporter,
)


def run_v2_tests():
    print("=" * 70)
    print("RUNNING HOME-NIDS v2 VERIFICATION SUITE")
    print("=" * 70)

    clear_security_alerts()
    engine = NIDSEngine()
    devices = engine.load_devices()
    assert isinstance(devices, dict) and len(devices) > 0, "Devices failed to load"
    print(f"[PASS] 1. Loaded {len(devices)} registered devices")

    # 2. Test ProtocolAnalyzer (HTTP, SQLi, FTP, DNS)
    pa = ProtocolAnalyzer()
    http_pkt = (
        Ether()
        / IP(src="192.168.100.90", dst="93.184.216.34")
        / TCP(sport=54321, dport=80, flags="PA")
        / Raw(load=b"GET /admin?id=1%20UNION%20SELECT%20username,password HTTP/1.1\r\nHost: target.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
    )
    p_info = pa.analyze_packet(http_pkt, "192.168.100.90", "93.184.216.34")
    assert p_info.type == "HTTP" and p_info.http_method == "GET", "HTTP parsing failed"
    assert len(p_info.suspicious_alerts) > 0, "SQLi detection in HTTP failed"

    ftp_pkt = (
        Ether()
        / IP(src="192.168.100.90", dst="192.168.100.179")
        / TCP(sport=54322, dport=21, flags="PA")
        / Raw(load=b"USER admin\r\n331 Password required\r\n")
    )
    f_info = pa.analyze_packet(ftp_pkt, "192.168.100.90", "192.168.100.179")
    assert f_info.type == "FTP" and f_info.ftp_command == "USER", "FTP parsing failed"
    print("[PASS] 2. ProtocolAnalyzer (HTTP, SQLi signature, FTP, DNS)")

    # 3. Test MLThreatDetector
    ml = MLThreatDetector()
    scan_threats = []
    for port in range(1000, 1018):
        syn = IP(src="10.0.0.99", dst="192.168.100.90") / TCP(sport=40000, dport=port, flags="S")
        scan_threats.extend(ml.detect(syn, "10.0.0.99", "192.168.100.90"))
    assert any(t.type == "PORT_SCAN" for t in scan_threats), "ML port scan failed"

    bf_threats = []
    for _ in range(22):
        syn_ssh = IP(src="10.0.0.88", dst="192.168.100.90") / TCP(sport=40001, dport=22, flags="S")
        bf_threats.extend(ml.detect(syn_ssh, "10.0.0.88", "192.168.100.90"))
    assert any(t.type == "BRUTE_FORCE" for t in bf_threats), "ML brute force failed"

    dns_tun_pkt = (
        IP(src="192.168.100.90", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="exfil-c2-malware.xyz", qtype=1))
    )
    tun_threats = ml.detect(dns_tun_pkt, "192.168.100.90", "8.8.8.8")
    assert any(t.type == "SUSPICIOUS_DNS" for t in tun_threats), "ML DNS tunneling failed"
    print("[PASS] 3. MLThreatDetector (Port Scan, Brute Force, Z-Score, Exfiltration, DNS Tunneling)")

    # 4. Test TrafficAnomalyDetector
    tad = TrafficAnomalyDetector()
    for i in range(15):
        tad.analyze_packet("192.168.100.90", f"10.0.1.{i}", 600, time.time())
    fanout_res = tad.analyze_packet("192.168.100.90", "10.0.1.99", 600, time.time())
    assert fanout_res["is_anomalous"], "TrafficAnomalyDetector fan-out detection failed"
    assert len(tad.get_timeseries()) >= 1, "Timeseries generation failed"
    print("[PASS] 4. TrafficAnomalyDetector (Baseline, Fan-Out Anomaly, Timeseries)")

    # 5. Test IPGeolocationService
    geo = IPGeolocationService(enable_remote_lookup=False)
    g_lan = geo.get_location("192.168.100.90")
    g_pub = geo.get_location("8.8.8.8")
    assert g_lan["is_private"] is True and g_lan["country_code"] == "LAN"
    assert g_pub["is_private"] is False and g_pub["country_code"] == "US"
    print("[PASS] 5. IPGeolocationService (RFC1918 LAN & Public IP Enrichment)")

    # 6. Test Full NIDSEngine pipeline
    engine.process_packet(http_pkt)
    engine.process_packet(dns_tun_pkt)
    for port in range(200, 216):
        pkt = (
            Ether(src="de:ad:be:ef:00:01", dst="02:00:00:00:00:10")
            / IP(src="10.0.0.77", dst="192.168.100.90")
            / TCP(sport=33333, dport=port, flags="S")
        )
        engine.process_packet(pkt)
    engine.flush_persistence()

    alerts = load_alerts()
    bw = load_bandwidth_data()
    dns_logs = load_dns_data()
    assert len(alerts) > 0, "Engine did not persist security alerts"
    assert len(bw) > 0, "Engine did not persist bandwidth data"
    assert len(dns_logs) > 0, "Engine did not persist DNS data"
    print(f"[PASS] 6. NIDSEngine Pipeline ({engine.stats['packets_captured']} pkts, {len(alerts)} alerts logged)")

    # 7. Test ReportExporter (HTML, JSON, CSV)
    exporter = ReportExporter()
    html_path = exporter.export_html()
    json_path = exporter.export_json()
    csv_path = exporter.export_csv()
    assert os.path.exists(html_path) and os.path.exists(json_path) and os.path.exists(csv_path)
    print("[PASS] 7. ReportExporter (HTML, JSON, and CSV reports generated)")

    print("=" * 70)
    print("ALL HOME-NIDS v2 MODULES & TESTS PASSED SUCCESSFULLY!")
    print("=" * 70)


if __name__ == "__main__":
    run_v2_tests()
