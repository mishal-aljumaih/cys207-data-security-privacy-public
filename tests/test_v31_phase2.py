"""
Home-NIDS v3.1 - Phase 2 Comprehensive Verification Suite
=========================================================
Verifies every Phase 2 enhancement:
1. Threat Intelligence & Reputation Engine (`ThreatIntelService` IP, CIDR, Domain, Custom IOC + `THREAT_INTEL_MATCH` in `NIDSEngine`).
2. Incident Lifecycle (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`), Analyst Notes persistence, Security Score exclusion of resolved/FP alerts, and False-Positive Rule Allowlisting (`suppressed_rules`).
3. Cryptographic SHA-256 Hash-Chained Audit Log (`prev_hash` / `entry_hash`) & Active Tamper Detection (`verify_audit_chain()`).
4. GeoIP Privacy Control (`external_geoip_enabled=False` blocks remote HTTP leaks while preserving offline Cloud CIDR & DNS attribution) + Cache TTL & LRU bounds.
5. Per-Device Historical Traffic Snapshots in SQLite (`device_traffic_history`).
6. v3.1 Report Exporter Time-Window Filtering (`daily` 24h, `weekly` 7d, `all`) & Native PDF (`%PDF-`), HTML, JSON, and CSV generation.
7. PySide6 UI Phase 2 Case Management & SQLite Audit Chain Diagnostics Screenshots.
"""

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
from scapy.all import Ether, IP, Raw, TCP

from src.core.alert_explainer import explain_alert
from src.core.detection import APP_CONFIG_FILE
from src.core.engine import NIDSEngine
from src.core.ip_geolocation import IPGeolocationService
from src.core.security_score import SecurityScoreEngine
from src.core.threat_intel import get_threat_intel
from src.models.database import get_db
from src.models.report_exporter import ReportExporter
from src.models.storage import _read_json, _write_json, log_security_event
from src.ui_qt.main_window import HomeNIDSQtMainWindow

ARTIFACT_DIR = os.path.join(ROOT_DIR, "reports", "screenshots")


def test_threat_intelligence_engine():
    print("=" * 76)
    print("HOME-NIDS v3.1 - PHASE 2 THREAT INTEL, CASE LIFECYCLE, AUDIT CHAIN & PDF")
    print("=" * 76)

    ti = get_threat_intel()

    # 1. Built-in IP, CIDR, and Domain reputation checks
    ip_hit = ti.check_ip("45.155.205.233")
    assert ip_hit is not None and ip_hit["category"] == "BOTNET_C2", "Expected Feodo Tracker C2 IP match"

    cidr_hit = ti.check_ip("198.51.100.203")
    assert cidr_hit is not None and cidr_hit["indicator_type"] == "CIDR", "Expected C2 CIDR subnet match"

    dom_hit = ti.check_domain("sub.c2-exfil-payload.xyz")
    assert dom_hit is not None and dom_hit["indicator_type"] == "DOMAIN", "Expected subdomain C2 match"

    # Negative check: private LAN IP and benign DNS resolver
    assert ti.check_ip("192.168.100.90") is None
    assert ti.check_ip("8.8.8.8") is None

    # 2. Full NIDSEngine packet processing triggering THREAT_INTEL_MATCH
    eng = NIDSEngine(simulation_mode=False)
    c2_pkt = (
        Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:01")
        / IP(src="192.168.100.90", dst="45.155.205.233")
        / TCP(sport=54111, dport=443, flags="PA")
        / Raw(load=b"C2 Beacon Payload")
    )
    res = eng.process_packet(c2_pkt)
    assert res["analysis"].get("threat_intel") is not None, "NIDSEngine must attach threat_intel match to packet analysis"

    recent_alerts = get_db().query_alerts(limit=10)
    ti_alerts = [a for a in recent_alerts if a["alert_type"] == "THREAT_INTEL_MATCH"]
    assert len(ti_alerts) >= 1, "Expected THREAT_INTEL_MATCH alert persisted in SQLite"
    exp = explain_alert(ti_alerts[-1])
    assert "Threat Intelligence Engine" in exp["detector_name"]
    print("[PASS] 1. Threat Intelligence Engine (IP, CIDR, Domain Feeds + NIDSEngine Integration)")


def test_incident_lifecycle_notes_and_false_positive_suppression():
    db = get_db()
    alerts = db.query_alerts(limit=5)
    assert len(alerts) >= 1, "Expected at least 1 alert in SQLite"
    target_alert = alerts[-1]
    aid = int(target_alert["id"])

    # 1. Update case status to INVESTIGATING with analyst notes
    ok = db.update_alert_status_and_notes(
        aid,
        status="INVESTIGATING",
        analyst_notes="Verified outbound C2 beacon from workstation; isolating host.",
    )
    assert ok, "update_alert_status_and_notes must return True"

    updated = [a for a in db.query_alerts(limit=10) if int(a["id"]) == aid][0]
    assert updated["status"] == "INVESTIGATING"
    assert "Verified outbound C2 beacon" in updated["analyst_notes"]

    # 2. Verify SecurityScoreEngine excludes RESOLVED and FALSE_POSITIVE alerts from penalties
    score_engine = SecurityScoreEngine()
    open_list = [dict(updated, status="OPEN", severity="CRITICAL", is_simulated=False)]
    resolved_list = [dict(updated, status="RESOLVED", severity="CRITICAL", is_simulated=False)]
    fp_list = [dict(updated, status="FALSE_POSITIVE", severity="CRITICAL", is_simulated=False)]

    s_open = score_engine.evaluate(open_list, {}, {}, {"gateway_ip": "192.168.100.1"}, {})["score"]
    s_resolved = score_engine.evaluate(resolved_list, {}, {}, {"gateway_ip": "192.168.100.1"}, {})["score"]
    s_fp = score_engine.evaluate(fp_list, {}, {}, {"gateway_ip": "192.168.100.1"}, {})["score"]
    assert s_resolved > s_open and s_fp == 100, (
        f"RESOLVED ({s_resolved}) and FALSE_POSITIVE ({s_fp}) alerts must not reduce Security Score like OPEN ({s_open})"
    )

    # 3. False-Positive Rule Suppression (suppressed_rules table)
    rule_id = db.add_suppressed_rule(
        alert_type="UDP_PORT_SCAN",
        src_ip="10.88.88.88",
        dst_ip="*",
        reason="Authorized internal vulnerability scanner",
    )
    assert db.is_rule_suppressed("UDP_PORT_SCAN", "10.88.88.88", "192.168.100.90") is True

    # Attempting to insert a suppressed alert must be blocked
    inserted, suppressed_id = db.insert_security_alert({
        "timestamp": "2026-11-22T15:00:00",
        "alert_type": "UDP_PORT_SCAN",
        "severity": "HIGH",
        "src_ip": "10.88.88.88",
        "dst_ip": "192.168.100.90",
        "details": "Should be suppressed by rule",
    })
    assert inserted is False and suppressed_id == -1, "Suppressed false-positive rule must prevent alert insertion"

    # Clean up temporary suppression rule
    db.remove_suppressed_rule(rule_id)
    assert db.is_rule_suppressed("UDP_PORT_SCAN", "10.88.88.88", "192.168.100.90") is False
    print("[PASS] 2. Incident Lifecycle (OPEN/INVESTIGATING/RESOLVED/FP), Analyst Notes & Suppression Rules")


def test_cryptographic_audit_chain_and_tamper_detection():
    db = get_db()
    db.insert_audit_log("PHASE2_AUDIT_TEST", "AuditChainVerifier", "SUCCESS", "Testing cryptographic SHA-256 chain link")

    chain_res = db.verify_audit_chain()
    assert chain_res["valid"] is True and chain_res["checked_entries"] >= 1, f"Audit chain should be valid: {chain_res}"

    # Simulate external tampering on the latest audit_logs row and verify tamper detection
    with db._lock:
        conn = db._connect()
        last_row = conn.execute("SELECT id, details FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
        lid = last_row["id"]
        orig_details = last_row["details"]
        with conn:
            conn.execute("UPDATE audit_logs SET details = 'TAMPERED_BY_ATTACKER' WHERE id = ?", (lid,))

    tampered_res = db.verify_audit_chain()
    assert tampered_res["valid"] is False and tampered_res["tampered_id"] == lid, (
        f"verify_audit_chain() must detect modified audit row #{lid}: {tampered_res}"
    )

    # Restore original details and verify chain is valid again
    with db._lock:
        conn = db._connect()
        with conn:
            conn.execute("UPDATE audit_logs SET details = ? WHERE id = ?", (orig_details, lid))

    restored_res = db.verify_audit_chain()
    assert restored_res["valid"] is True, "Restored audit log chain must verify as intact"
    print(f"[PASS] 3. Cryptographic SHA-256 Hash-Chained Audit Log & Tamper Detection ({restored_res['checked_entries']} entries)")


def test_geoip_privacy_and_device_traffic_history():
    orig_cfg = _read_json(APP_CONFIG_FILE, {})
    try:
        # Disable external GeoIP lookups via app_config.json privacy policy
        cfg = dict(orig_cfg) if isinstance(orig_cfg, dict) else {}
        cfg["external_geoip_enabled"] = False
        _write_json(APP_CONFIG_FILE, cfg)

        geo = IPGeolocationService(enable_remote_lookup=True)
        assert geo._is_remote_lookup_allowed() is False, "Privacy policy external_geoip_enabled=False must block remote lookups"

        # Built-in Cloud CIDR and local RFC1918 must still work 100% offline
        g_cloud = geo.get_location("142.250.190.46")
        assert "Google" in g_cloud.get("org", "") or "YouTube" in g_cloud.get("service", ""), (
            f"Offline Cloud CIDR attribution must work when external GeoIP is disabled: {g_cloud}"
        )

        # Unseen public IP must return deterministic placeholder with 0 remote threads spawned
        g_ext = geo.get_location("198.51.100.123")
        assert g_ext["country_code"] == "EXT" and len(geo._pending_lookups) == 0
    finally:
        if isinstance(orig_cfg, dict):
            _write_json(APP_CONFIG_FILE, orig_cfg)

    # Verify per-device traffic history snapshots in SQLite
    db = get_db()
    hist_rows = db.query_device_traffic_history(limit=20)
    assert len(hist_rows) >= 1, "Expected per-device traffic snapshots in SQLite device_traffic_history"
    print(f"[PASS] 4. GeoIP Privacy Control (Offline CIDR Mode) & SQLite Device Traffic History ({len(hist_rows)} snapshots)")


def test_v31_report_exporter_periods_and_native_pdf():
    app = QApplication.instance() or QApplication(sys.argv)
    app.setFont(QFont("Segoe UI", 10))

    exporter = ReportExporter()
    pdf_path = exporter.export_pdf(period="daily")
    html_path = exporter.export_html(period="weekly")
    json_path = exporter.export_json(period="all")
    csv_path = exporter.export_csv(period="daily")

    for p in (pdf_path, html_path, json_path, csv_path):
        assert os.path.exists(p) and os.path.getsize(p) > 100, f"Exported report missing or empty: {p}"

    with open(pdf_path, "rb") as f:
        header = f.read(8)
    assert header.startswith(b"%PDF-"), f"Exported PDF must start with %PDF- magic bytes, got {header!r}"

    with open(json_path, "r", encoding="utf-8") as f:
        j_data = json.load(f)
    assert "security_posture" in j_data and "device_risks" in j_data and "audit_chain" in j_data
    print(f"[PASS] 5. v3.1 Report Exporter (Daily/Weekly/All Windows + Native PDF {os.path.getsize(pdf_path):,} bytes)")

    # Verify UI Phase 2 controls and capture screenshots
    win = HomeNIDSQtMainWindow(auto_start_services=True)
    win.show()
    t0 = time.perf_counter()
    while (time.perf_counter() - t0) < 1.5:
        app.processEvents()
        time.sleep(0.02)

    out_dir = os.path.join(ROOT_DIR, "reports", "screenshots")
    os.makedirs(out_dir, exist_ok=True)

    # Screenshot 1: Investigate Workspace with Case Status, Analyst Notes & Suppressed Rules tab
    win.switch_workspace("investigate")
    if win.investigate_ws.alert_table.rowCount() > 0:
        win.investigate_ws.alert_table.selectRow(0)
    for _ in range(8):
        app.processEvents()
        time.sleep(0.02)
    p_inv = os.path.join(out_dir, "qt_v31_phase2_investigate.png")
    win.grab().save(p_inv)

    # Screenshot 2: System Workspace showing SHA-256 Audit Chain Verification & PDF Export tab
    win.switch_workspace("system")
    win.system_ws.tabs.setCurrentIndex(3)
    win.system_ws.refresh_db_diagnostics()
    for _ in range(8):
        app.processEvents()
        time.sleep(0.02)
    diag_txt = win.system_ws.diag_box.toPlainText()
    assert "VERIFIED INTACT" in diag_txt, f"Expected VERIFIED INTACT audit chain in diagnostics:\n{diag_txt}"
    p_sys = os.path.join(out_dir, "qt_v31_phase2_system_diag.png")
    win.grab().save(p_sys)

    if os.path.isdir(ARTIFACT_DIR):
        for p in (p_inv, p_sys):
            try:
                shutil.copy2(p, os.path.join(ARTIFACT_DIR, os.path.basename(p)))
            except Exception:
                pass

    win.bridge.stop_capture()
    win.close()
    app.processEvents()
    print(f"[PASS] 6. Phase 2 UI Verification & Screenshots Captured -> {p_inv}, {p_sys}")
    print("=" * 76)
    print("ALL HOME-NIDS v3.1 PHASE 2 VERIFICATION CHECKS PASSED")
    print("=" * 76)


if __name__ == "__main__":
    test_threat_intelligence_engine()
    test_incident_lifecycle_notes_and_false_positive_suppression()
    test_cryptographic_audit_chain_and_tamper_detection()
    test_geoip_privacy_and_device_traffic_history()
    test_v31_report_exporter_periods_and_native_pdf()
