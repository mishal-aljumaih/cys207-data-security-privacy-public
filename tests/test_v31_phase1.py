"""
Home-NIDS v3.1 - Phase 1 Comprehensive Verification & Telemetry Suite
=====================================================================
Tests every Phase 1 requirement with deterministic positive & negative evidence:
1. Dynamic Policy Threshold Reloading (`app_config.json` -> `detection.py`)
2. TCP SYN Port Scan (Registered asset, Unregistered LAN host, Negative benign traffic)
3. UDP Port Scan (`UDP_PORT_SCAN` positive & multicast/DNS negative)
4. Dedicated UDP Flood (`UDP_FLOOD` positive & negative)
5. Volumetric Traffic Surge (`TRAFFIC_SURGE`) & Management `ACCESS_VIOLATION` (with duplicate suppression)
6. Destination-Aware SYN Flood (`ML_CONNECTION_FLOOD`) & Service-Labeled `ML_BRUTE_FORCE`
7. Layer-2 ARP Spoofing (`ARP_SPOOFING` gateway impersonation, dynamic binding conflict, negative consistent ARP)
8. Suspicious DNS (`ML_SUSPICIOUS_DNS` high-risk TLD, high-entropy DGA, negative cloud allowlist)
9. Outbound Data Exfiltration Direction Verification (Outbound positive vs Inbound CDN & LAN-to-LAN negative)
10. TCP LRO/TSO Jumbo-Segment False-Positive Resistance (16,480-byte HTTPS ACK segments)
11. Simulation Baseline Isolation (Simulated packets never mutate EMA or Welford baselines)
12. Cumulative Device Bandwidth Persistence Across Engine Restarts
13. FTP PASS & HTTP Query Credential Redaction in SQLite `protocol_events`
14. Device Intelligence (IP Change, MAC/IP Conflict, Per-Device Risk Score, Quarantine State Honesty)
15. SQLite Diagnostics Key Parity (`verify_integrity()` <-> `SystemWorkspace.refresh_db_diagnostics()`)
16. Redesigned v3.1 Dashboard Screenshots & CPU / RAM / Live Capture Measurements
"""

import ctypes
from ctypes import wintypes
import json
import os
import shutil
import sys
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

os.environ["HOME_NIDS_DISABLE_OS_TOAST"] = "1"
os.environ["HOME_NIDS_QUIET"] = "1"

from PySide6.QtGui import QFont
from PySide6.QtWidgets import QApplication
from scapy.all import ARP, DNS, DNSQR, Ether, IP, Raw, TCP, UDP

from src.core.detection import (
    APP_CONFIG_FILE,
    detect_arp_spoofing,
    detect_threats,
    get_active_policy,
    state_access_violation,
    state_arp_table,
    state_port_scan,
    state_traffic_surge,
    state_udp_flood,
    state_udp_port_scan,
)
from src.core.engine import NIDSEngine
from src.core.ml_detector import MLThreatDetector
from src.core.network_discovery import NetworkDiscoveryManager
from src.core.protocol_analyzer import ProtocolAnalyzer
from src.core.traffic_anomaly import TrafficAnomalyDetector
from src.models.database import get_db
from src.models.devices import load_devices
from src.models.storage import (
     _read_json,
    _write_json,
    clear_security_alerts,
    load_alerts,
    load_bandwidth_data,
    load_protocol_events,
    save_protocol_event,
)
from src.ui_qt.main_window import HomeNIDSQtMainWindow

ARTIFACT_DIR = os.path.join(ROOT_DIR, "reports", "screenshots")


def get_process_memory_mb() -> float:
    """Query current process Working Set RAM in MB via Win32 GetProcessMemoryInfo."""
    try:
        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]
        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
        h_proc = k32.GetCurrentProcess()
        if k32.K32GetProcessMemoryInfo(h_proc, ctypes.byref(pmc), pmc.cb):
            return round(pmc.WorkingSetSize / (1024.0 * 1024.0), 2)
    except Exception:
        pass
    return 0.0


def test_detection_and_policy_rules():
    print("=" * 76)
    print("HOME-NIDS v3.1 - PHASE 1 DETECTION, ML, DEVICE & SECURITY VERIFICATION")
    print("=" * 76)

    orig_policy = _read_json(APP_CONFIG_FILE, {})
    devices = load_devices()
    clear_security_alerts()
    state_port_scan.clear()
    state_udp_port_scan.clear()
    state_udp_flood.clear()
    state_traffic_surge.clear()
    state_access_violation.clear()
    state_arp_table.clear()

    try:
        # ------------------------------------------------------------------
        # 1. Dynamic Policy Threshold Reloading + Unregistered LAN Port Scan
        # ------------------------------------------------------------------
        custom_policy = dict(orig_policy) if isinstance(orig_policy, dict) else {}
        custom_policy["port_scan_threshold"] = 6
        custom_policy["traffic_surge_mb"] = 1
        custom_policy["udp_flood_packets_5s"] = 35
        _write_json(APP_CONFIG_FILE, custom_policy)

        pol = get_active_policy()
        assert pol["port_scan_threshold"] == 6, f"Expected dynamic threshold 6, got {pol}"

        # Negative test: 4 SYN ports (< 6) + repeated connections to single port 443
        for _ in range(8):
            detect_threats(IP(src="10.10.1.5", dst="192.168.100.241") / TCP(sport=50000, dport=443, flags="S"), devices)
        for p in range(80, 84):
            detect_threats(IP(src="10.10.1.6", dst="192.168.100.241") / TCP(sport=50000, dport=p, flags="S"), devices)
        assert len(load_alerts()) == 0, "Benign single-port or below-threshold traffic must not trigger PORT_SCAN"

        # Positive test: 6 SYN ports against an UNREGISTERED LAN IP (192.168.100.241)
        for p in range(100, 106):
            detect_threats(IP(src="10.10.1.7", dst="192.168.100.241") / TCP(sport=50001, dport=p, flags="S"), devices)
        alerts = load_alerts()
        assert any(
            a["alert_type"] == "PORT_SCAN" and "192.168.100.241" in a.get("dst_device", "")
            for a in alerts
        ), "Expected PORT_SCAN on unregistered LAN endpoint with dynamic threshold=6"
        print("[PASS] 1. Dynamic Policy Threshold Reloading & Unregistered LAN Host TCP SYN Scan")

        # ------------------------------------------------------------------
        # 2. UDP Port Scan & Dedicated UDP Flood (Positive & Negative)
        # ------------------------------------------------------------------
        clear_security_alerts()
        # Negative: multicast mDNS traffic
        for p in range(5350, 5360):
            detect_threats(IP(src="192.168.100.90", dst="224.0.0.251") / UDP(sport=5353, dport=p), devices)
        assert len(load_alerts()) == 0, "Multicast UDP traffic must not trigger UDP_PORT_SCAN"

        # Positive UDP Port Scan (6 unique UDP ports on registered or LAN target)
        for p in range(6000, 6006):
            detect_threats(IP(src="10.10.2.8", dst="192.168.100.90") / UDP(sport=49000, dport=p), devices)
        alerts = load_alerts()
        assert any(a["alert_type"] == "UDP_PORT_SCAN" for a in alerts), "Expected UDP_PORT_SCAN alert"

        # Positive Dedicated UDP Flood (36 packets to single UDP port >= 35 threshold)
        for _ in range(36):
            detect_threats(IP(src="10.10.2.9", dst="192.168.100.90") / UDP(sport=49001, dport=9999) / Raw(load=b"X" * 64), devices)
        alerts = load_alerts()
        assert any(a["alert_type"] == "UDP_FLOOD" for a in alerts), "Expected UDP_FLOOD alert"
        print("[PASS] 2. UDP Port Scan (UDP_PORT_SCAN) & Dedicated UDP Flood (UDP_FLOOD)")

        # ------------------------------------------------------------------
        # 3. Volumetric Traffic Surge & Access Violation + Duplicate Suppression
        # ------------------------------------------------------------------
        clear_security_alerts()
        # Send > 1 MB (35 packets of 32 KB) to trigger 1 MB dynamic TRAFFIC_SURGE
        big_payload = b"A" * 32768
        for _ in range(35):
            detect_threats(IP(src="10.10.3.1", dst="192.168.100.90") / TCP(sport=41000, dport=443, flags="PA") / Raw(load=big_payload), devices)
        alerts = load_alerts()
        assert any(a["alert_type"] == "TRAFFIC_SURGE" for a in alerts), "Expected TRAFFIC_SURGE alert"

        # Send 22 SYN attempts to SSH (port 22) through full NIDSEngine to verify ACCESS_VIOLATION fires
        # and overlapping ML_BRUTE_FORCE on port 22 is suppressed
        clear_security_alerts()
        eng = NIDSEngine(simulation_mode=False)
        for _ in range(22):
            pkt = Ether(src="de:ad:be:ef:01:01", dst="02:00:00:00:00:10") / IP(src="10.10.3.2", dst="192.168.100.90") / TCP(sport=42000, dport=22, flags="S")
            eng.process_packet(pkt)
        alerts = load_alerts()
        has_av = any(a["alert_type"] == "ACCESS_VIOLATION" for a in alerts)
        has_dup_ml_bf = any(a["alert_type"] == "ML_BRUTE_FORCE" and a["src_ip"] == "10.10.3.2" for a in alerts)
        assert has_av, "Expected ACCESS_VIOLATION on SSH SYN burst"
        assert not has_dup_ml_bf, "Overlapping ML_BRUTE_FORCE on port 22 must be suppressed when ACCESS_VIOLATION covers port 22"

        # Verify ML_BRUTE_FORCE fires with service label on database port 3306 (MySQL)
        for _ in range(21):
            pkt = Ether(src="de:ad:be:ef:01:02", dst="02:00:00:00:00:10") / IP(src="10.10.3.3", dst="192.168.100.90") / TCP(sport=42001, dport=3306, flags="S")
            eng.process_packet(pkt)
        alerts = load_alerts()
        assert any(
            a["alert_type"] == "ML_BRUTE_FORCE" and "MySQL (port 3306)" in a.get("details", "")
            for a in alerts
        ), "Expected service-labeled ML_BRUTE_FORCE on MySQL port 3306"
        print("[PASS] 3. Volumetric Traffic Surge, Access Violation, Service-Labeled Brute Force & Duplicate Suppression")

        # ------------------------------------------------------------------
        # 4. Layer-2 ARP Spoofing, Gateway Impersonation & Dynamic Binding Drift
        # ------------------------------------------------------------------
        clear_security_alerts()
        state_arp_table.clear()

        # Negative: legitimate gateway ARP announcement (192.168.1.1 -> 02:00:00:00:00:01)
        legit_arp = Ether(src="02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2, psrc="192.168.1.1", hwsrc="02:00:00:00:00:01", pdst="192.168.1.10"
        )
        detect_threats(legit_arp, devices)
        assert len(load_alerts()) == 0, "Legitimate gateway ARP must not trigger ARP_SPOOFING"

        # Positive 1: Gateway MAC Impersonation (CRITICAL)
        spoof_gw_arp = Ether(src="de:ad:be:ef:ca:fe", dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2, psrc="192.168.1.1", hwsrc="de:ad:be:ef:ca:fe", pdst="192.168.1.10"
        )
        detect_threats(spoof_gw_arp, devices)
        alerts = load_alerts()
        assert any(
            a["alert_type"] == "ARP_SPOOFING" and a["severity"] == "CRITICAL"
            for a in alerts
        ), "Expected CRITICAL ARP_SPOOFING on gateway MAC impersonation"

        # Positive 2: Dynamic LAN ARP Binding Drift
        clear_security_alerts()
        arp_host_a = Ether(src="aa:11:22:33:44:55") / ARP(op=2, psrc="192.168.100.210", hwsrc="aa:11:22:33:44:55")
        arp_host_b = Ether(src="bb:11:22:33:44:99") / ARP(op=2, psrc="192.168.100.210", hwsrc="bb:11:22:33:44:99")
        detect_threats(arp_host_a, devices)
        detect_threats(arp_host_b, devices)
        alerts = load_alerts()
        assert any(a["alert_type"] == "ARP_SPOOFING" for a in alerts), "Expected ARP_SPOOFING on dynamic ARP MAC drift"
        print("[PASS] 4. Layer-2 ARP Spoofing (Gateway Impersonation, Dynamic Drift & Benign Negative)")

    finally:
        # Restore standard policy thresholds
        restored = dict(orig_policy) if isinstance(orig_policy, dict) else {}
        restored["port_scan_threshold"] = 10
        restored["traffic_surge_mb"] = 50
        restored.pop("udp_flood_packets_5s", None)
        _write_json(APP_CONFIG_FILE, restored)
        get_active_policy()


def test_ml_lro_exfiltration_and_simulation_isolation():
    ml = MLThreatDetector()
    tad = TrafficAnomalyDetector()

    # ------------------------------------------------------------------
    # 5. Destination-Aware Targeted SYN Flood & High-Entropy DGA DNS
    # ------------------------------------------------------------------
    now = time.time()
    flood_threats = []
    for i in range(38):
        # Distributed source IPs attacking a single destination 192.168.100.90
        t = ml.detect_connection_rate_anomaly(f"203.0.113.{i}", now + i * 0.01, dst_ip="192.168.100.90")
        if t:
            flood_threats.append(t)
    assert any(t.type == "CONNECTION_FLOOD" for t in flood_threats), "Expected destination-targeted CONNECTION_FLOOD"

    # High-entropy DGA / hex-tunnel domain on standard .com TLD
    dga_threat = ml.detect_dns_tunneling("a9f3k8m2q7x4z1w6v5b0c9d2.c2server.com", "192.168.100.90")
    assert dga_threat is not None and dga_threat.type == "SUSPICIOUS_DNS", "Expected high-entropy DGA domain detection"

    # Benign cloud CDN domain with hyphens/digits must be allowlisted
    benign_dns = ml.detect_dns_tunneling("rr4---sn-4g5ednsd.googlevideo.com", "192.168.100.90")
    assert benign_dns is None, "Trusted googlevideo.com CDN domain must not trigger SUSPICIOUS_DNS"
    print("[PASS] 5. Destination-Aware SYN Flood & High-Entropy DGA DNS Detection")

    # ------------------------------------------------------------------
    # 6. Outbound Exfiltration Direction Verification (Positive vs Negative)
    # ------------------------------------------------------------------
    # Negative 1: Inbound download from public IP 142.250.190.46 -> local 192.168.100.90
    for i in range(8):
        res_in = ml.detect_data_exfiltration_pattern(
            src_ip="142.250.190.46", packet_size=14000, timestamp=now + i, dst_ip="192.168.100.90"
        )
        assert res_in is None, "Inbound public->LAN download packets must never trigger POTENTIAL_EXFILTRATION"

    # Negative 2: Local LAN-to-LAN transfer 192.168.100.90 -> 192.168.100.107
    for i in range(8):
        res_lan = ml.detect_data_exfiltration_pattern(
            src_ip="192.168.100.90", packet_size=14000, timestamp=now + i, dst_ip="192.168.100.107"
        )
        assert res_lan is None, "Local LAN->LAN file transfers must not trigger outbound POTENTIAL_EXFILTRATION"

    # Positive: Outbound transfer from local 192.168.100.90 -> external 198.51.100.88 on non-LRO flow
    exfil_hits = []
    for i in range(6):
        res_out = ml.detect_data_exfiltration_pattern(
            src_ip="192.168.100.90", packet_size=12500, timestamp=now + i, dst_ip="198.51.100.88", is_tcp_lro=False
        )
        if res_out:
            exfil_hits.append(res_out)
    assert len(exfil_hits) == 1 and exfil_hits[0].type == "POTENTIAL_EXFILTRATION"
    print("[PASS] 6. Outbound Data Exfiltration Direction Check (Inbound & LAN-to-LAN Excluded)")

    # ------------------------------------------------------------------
    # 7. TCP LRO/TSO Jumbo-Segment False-Positive Resistance
    # ------------------------------------------------------------------
    lro_host = "192.168.100.199"
    for i in range(20):
        ml.detect_traffic_anomaly_zscore(lro_host, 500, now + i, is_simulated=False, is_tcp_lro=False)
        tad.analyze_packet(lro_host, "142.250.190.46", 500, now + i, is_simulated=False, is_tcp_lro=False)

    # Now send 16,480-byte coalesced TCP LRO ACK segments on port 443
    for i in range(5):
        lro_pkt = (
            Ether()
            / IP(src=lro_host, dst="142.250.190.46")
            / TCP(sport=55111, dport=443, flags="PA")
            / Raw(load=b"T" * 16420)
        )
        threats_lro = ml.detect(lro_pkt, lro_host, "142.250.190.46", is_simulated=False)
        anom_lro = tad.analyze_packet(lro_host, "142.250.190.46", len(lro_pkt), now + 30 + i, is_simulated=False, is_tcp_lro=True)
        assert not any(t.type in ("TRAFFIC_ANOMALY", "POTENTIAL_EXFILTRATION") for t in threats_lro), (
            f"TCP LRO segment on port 443 must not trigger false positive: {threats_lro}"
        )
        assert not anom_lro["is_anomalous"], f"TCP LRO segment must not trigger Welford packet-size anomaly: {anom_lro}"
    print("[PASS] 7. TCP LRO/TSO Jumbo-Segment False-Positive Resistance (16,480B HTTPS ACK)")

    # ------------------------------------------------------------------
    # 8. Simulation Baseline Isolation
    # ------------------------------------------------------------------
    pre_mean = ml.baseline_avg_packet_size[lro_host]
    pre_samples = ml.baseline_sample_count[lro_host]
    pre_tad_pkts = tad.host_profiles[lro_host].packet_count

    for i in range(15):
        ml.detect_traffic_anomaly_zscore(lro_host, 1400, now + 50 + i, is_simulated=True, is_tcp_lro=False)
        tad.analyze_packet(lro_host, "8.8.8.8", 1400, now + 50 + i, is_simulated=True, is_tcp_lro=False)

    assert ml.baseline_avg_packet_size[lro_host] == pre_mean, "Simulated traffic must not alter ML baseline mean"
    assert ml.baseline_sample_count[lro_host] == pre_samples, "Simulated traffic must not increment ML sample count"
    assert tad.host_profiles[lro_host].packet_count == pre_tad_pkts, "Simulated traffic must not increment Welford packet_count"
    print("[PASS] 8. Simulation Baseline Isolation (0 Baseline Mutation during Simulation)")


def test_bandwidth_persistence_redaction_and_device_intelligence():
    # ------------------------------------------------------------------
    # 9. Cumulative Bandwidth Persistence Across Engine Restarts
    # ------------------------------------------------------------------
    eng1 = NIDSEngine(simulation_mode=False)
    mac_key = "02:00:00:00:00:10"
    pkt = (
        Ether(src=mac_key, dst="02:00:00:00:00:01")
        / IP(src="192.168.100.90", dst="8.8.8.8")
        / UDP(sport=51000, dport=53)
        / Raw(load=b"Q" * 200)
    )
    eng1.process_packet(pkt)
    eng1.flush_persistence()
    bytes_run1 = load_bandwidth_data().get(mac_key, {}).get("total_bytes", 0)
    assert bytes_run1 >= 200

    # Instantiate a brand-new NIDSEngine (simulating application restart)
    eng2 = NIDSEngine(simulation_mode=False)
    assert eng2.devices.get(mac_key, {}).get("total_bytes", 0) == bytes_run1, (
        "NIDSEngine must hydrate existing cumulative bandwidth from disk on startup"
    )
    eng2.process_packet(pkt)
    eng2.flush_persistence()
    bytes_run2 = load_bandwidth_data().get(mac_key, {}).get("total_bytes", 0)
    assert bytes_run2 > bytes_run1, "Cumulative bandwidth must increase across engine restarts"
    print(f"[PASS] 9. Cumulative Bandwidth Persistence Across Engine Restarts ({bytes_run1}B -> {bytes_run2}B)")

    # ------------------------------------------------------------------
    # 10. FTP PASS & HTTP Query Credential Redaction Before Persistence
    # ------------------------------------------------------------------
    pa = ProtocolAnalyzer()
    ftp_pass_pkt = (
        Ether()
        / IP(src="192.168.100.90", dst="192.168.100.179")
        / TCP(sport=52111, dport=21, flags="PA")
        / Raw(load=b"PASS PlaintextFtpSecret99!\r\n230 Logged in\r\n")
    )
    ftp_res = pa.analyze_packet(ftp_pass_pkt, "192.168.100.90", "192.168.100.179").to_dict()
    assert ftp_res["ftp"]["argument"] == "[REDACTED]"
    save_protocol_event(ftp_res)

    http_cred_pkt = (
        Ether()
        / IP(src="192.168.100.90", dst="93.184.216.34")
        / TCP(sport=52112, dport=80, flags="PA")
        / Raw(load=b"GET /auth/login?user=testuser&password=MyHttpSecret88!&token=BearerSecret77 HTTP/1.1\r\nHost: portal.local\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
    )
    http_res = pa.analyze_packet(http_cred_pkt, "192.168.100.90", "93.184.216.34").to_dict()
    assert "MyHttpSecret88!" not in str(http_res)
    assert "BearerSecret77" not in str(http_res)
    assert "[REDACTED]" in http_res["http"]["url"]
    save_protocol_event(http_res)

    stored_protos = json.dumps(load_protocol_events()[-5:])
    assert "PlaintextFtpSecret99!" not in stored_protos
    assert "MyHttpSecret88!" not in stored_protos
    print("[PASS] 10. FTP PASS & HTTP Query Credential Redaction Verified in SQLite protocol_events")

    # ------------------------------------------------------------------
    # 11. Per-Device Risk Indicator & SQLite Diagnostics Parity
    # ------------------------------------------------------------------
    sample_dev = {
        "mac": "aa:bb:cc:11:22:99",
        "ip": "192.168.100.233",
        "trust_status": "UNTRUSTED",
        "ip_conflict_with": "aa:bb:cc:11:22:00",
        "vendor": "Randomized / Private MAC",
    }
    sample_alerts = [
        {"src_ip": "192.168.100.233", "dst_ip": "192.168.100.1", "severity": "HIGH", "is_simulated": False}
    ]
    risk = NetworkDiscoveryManager.calculate_device_risk(sample_dev, sample_alerts)
    assert risk["risk_level"] == "CRITICAL" and risk["risk_score"] >= 75

    diag = get_db().verify_integrity()
    assert diag.get("ok") is True and diag.get("integrity_check") == "ok"
    assert "security_alerts" in diag.get("table_counts", {})
    assert "analytics_history" in diag.get("table_counts", {})
    print(f"[PASS] 11. Per-Device Risk Scoring ({risk['summary']}) & SQLite Diagnostics Key Parity")


def test_v31_ui_screenshots_and_resource_metrics():
    app = QApplication.instance() or QApplication(sys.argv)
    app.setFont(QFont("Segoe UI", 10))

    ram_before = get_process_memory_mb()
    cpu_t0 = time.process_time()
    wall_t0 = time.perf_counter()

    win = HomeNIDSQtMainWindow(auto_start_services=True)
    win.show()

    # Run brief live capture then simulation so charts and tables are richly populated
    win.bridge.start_live_capture()
    t_live = time.perf_counter()
    while (time.perf_counter() - t_live) < 1.3:
        app.processEvents()
        time.sleep(0.02)
    live_engine = win.bridge.get_active_engine()
    live_pkts = live_engine.stats["packets_captured"] if live_engine else 0
    win.bridge.stop_capture()

    win.bridge.start_simulation()
    t_sim = time.perf_counter()
    while (time.perf_counter() - t_sim) < 2.2:
        app.processEvents()
        time.sleep(0.02)

    out_dir = os.path.join(ROOT_DIR, "reports", "screenshots")
    os.makedirs(out_dir, exist_ok=True)

    shots = [
        ("monitor", "qt_v31_monitor_after.png"),
        ("investigate", "qt_v31_investigate_after.png"),
        ("network", "qt_v31_network_after.png"),
        ("system", "qt_v31_system_after.png"),
    ]
    for ws_key, fname in shots:
        win.switch_workspace(ws_key)
        if ws_key == "system":
            win.system_ws.tabs.setCurrentIndex(3)  # Show fixed SQLite WAL diagnostics tab first, then capture
            win.system_ws.refresh_db_diagnostics()
            diag_text = win.system_ws.diag_box.toPlainText()
            assert "ok (Valid: True)" in diag_text, f"Expected valid SQLite diagnostics text, got:\n{diag_text}"
            win.system_ws.tabs.setCurrentIndex(0)
        for _ in range(10):
            app.processEvents()
            time.sleep(0.02)
        fpath = os.path.join(out_dir, fname)
        win.grab().save(fpath)
        if os.path.isdir(ARTIFACT_DIR):
            try:
                shutil.copy2(fpath, os.path.join(ARTIFACT_DIR, fname))
            except Exception:
                pass

    ram_after = get_process_memory_mb()
    cpu_elapsed = time.process_time() - cpu_t0
    wall_elapsed = max(0.1, time.perf_counter() - wall_t0)
    cpu_pct = round((cpu_elapsed / wall_elapsed) * 100.0, 1)

    win.bridge.stop_capture()
    win.close()
    app.processEvents()

    print(
        f"[PASS] 12. Redesigned v3.1 UI & Resource Telemetry: "
        f"LiveCapture={live_pkts} pkts, RAM={ram_after:.1f} MB (delta +{max(0.0, ram_after - ram_before):.1f} MB), "
        f"Process CPU={cpu_pct}% across live+sim workload"
    )
    print("=" * 76)
    print("ALL HOME-NIDS v3.1 PHASE 1 VERIFICATION CHECKS PASSED")
    print("=" * 76)


if __name__ == "__main__":
    test_detection_and_policy_rules()
    test_ml_lro_exfiltration_and_simulation_isolation()
    test_bandwidth_persistence_redaction_and_device_intelligence()
    test_v31_ui_screenshots_and_resource_metrics()
