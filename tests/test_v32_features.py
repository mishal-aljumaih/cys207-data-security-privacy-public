"""
Home-NIDS v3.2 - Comprehensive v3.2 Feature Verification Suite
==============================================================
Verifies:
1. Encrypted Traffic Analysis (ETA / JA3 Fingerprinting) + Threat Intel JA3 matching (zero decryption)
2. Opt-in AbuseIPDB v2 External Threat Intel (disabled by default, disk cache, rate-limit protection)
3. Configurable ACCESS_VIOLATION_PORTS in config/app_config.json
4. Date + Format Report Folder Structure: reports/<YYYY-MM-DD>/<format>/home_nids_v32_report_<period>_<ts>.<ext>
5. Startup Lag Elimination (< 1.5s first paint, deferred imports/workspaces, background QThread init)
6. Native Windows Toast Test Button ("Test Windows Alert (OS Toast)") & NotificationManager.send_toast(..., force=True)
"""

import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from unittest.mock import patch

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

os.environ["HOME_NIDS_QUIET"] = "1"

from scapy.all import Ether, IP, Raw, TCP

from src.core.detection import APP_CONFIG_FILE, detect_threats, get_active_policy, state_access_violation
from src.core.engine import NIDSEngine
from src.core.notification_manager import NotificationManager, get_notification_manager
from src.core.protocol_analyzer import ProtocolAnalyzer
from src.core.threat_intel import ThreatIntelService, get_threat_intel
from src.core.tls_fingerprint import parse_tls_client_hello
from src.models.database import get_db
from src.models.devices import load_devices
from src.models.report_exporter import ReportExporter
from src.models.storage import _read_json, _write_json, clear_security_alerts, load_alerts


def _build_tls_client_hello(
    client_version: int = 0x0303,
    ciphers=None,
    extensions=None,
    curves=None,
    point_formats=None,
    sni: str = "",
) -> bytes:
    """Construct a valid raw TLS ClientHello record for deterministic JA3 testing."""
    ciphers = ciphers if ciphers is not None else [0x1301, 0x1302, 0xC02F, 0xC02B]
    extensions = extensions if extensions is not None else [0x0000, 0x000A, 0x000B, 0x002B]
    curves = curves if curves is not None else [0x001D, 0x0017, 0x0018]
    point_formats = point_formats if point_formats is not None else [0x00]

    ext_bytes = bytearray()
    for ext in extensions:
        if ext == 0x0000 and sni:
            host_b = sni.encode("ascii")
            sni_entry = struct.pack("!BH", 0, len(host_b)) + host_b
            sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
            ext_bytes += struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
        elif ext == 0x000A:
            c_raw = b"".join(struct.pack("!H", c) for c in curves)
            body = struct.pack("!H", len(c_raw)) + c_raw
            ext_bytes += struct.pack("!HH", 0x000A, len(body)) + body
        elif ext == 0x000B:
            pf_raw = bytes(point_formats)
            body = struct.pack("!B", len(pf_raw)) + pf_raw
            ext_bytes += struct.pack("!HH", 0x000B, len(body)) + body
        elif ext == 0x002B:
            sv_raw = struct.pack("!H", 0x0304)
            body = struct.pack("!B", len(sv_raw)) + sv_raw
            ext_bytes += struct.pack("!HH", 0x002B, len(body)) + body
        else:
            ext_bytes += struct.pack("!HH", ext, 0)

    ciphers_raw = b"".join(struct.pack("!H", c) for c in ciphers)
    body = bytearray()
    body += struct.pack("!H", client_version)
    body += b"\x11" * 32  # Random
    body += b"\x00"  # Session ID length = 0
    body += struct.pack("!H", len(ciphers_raw)) + ciphers_raw
    body += b"\x01\x00"  # Compression methods: null
    body += struct.pack("!H", len(ext_bytes)) + ext_bytes

    hs_header = b"\x01" + len(body).to_bytes(3, "big")
    hs = hs_header + body
    record = struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs
    return bytes(record)


def test_ja3_fingerprinting_and_threat_intel():
    # Include GREASE values (0x0a0a, 0x2a2a, 0xfafa) that MUST be filtered per JA3 spec
    payload = _build_tls_client_hello(
        client_version=0x0303,
        ciphers=[0x0A0A, 0x1301, 0x1302, 0xC02F],
        extensions=[0x2A2A, 0x0000, 0x000A, 0x000B, 0x002B],
        curves=[0xFAFA, 0x001D, 0x0017],
        point_formats=[0x00],
        sni="api.example.com",
    )
    parsed = parse_tls_client_hello(payload)
    assert parsed is not None, "Expected valid TLS ClientHello parse"

    expected_ja3_str = (
        f"{0x0303},"
        f"{0x1301}-{0x1302}-{0xC02F},"
        f"{0x0000}-{0x000A}-{0x000B}-{0x002B},"
        f"{0x001D}-{0x0017},"
        f"0"
    )
    expected_md5 = hashlib.md5(expected_ja3_str.encode("ascii")).hexdigest()
    assert parsed["ja3_string"] == expected_ja3_str, f"JA3 string mismatch: {parsed['ja3_string']}"
    assert parsed["ja3_hash"] == expected_md5, f"JA3 MD5 mismatch: {parsed['ja3_hash']}"
    assert parsed["sni"] == "api.example.com"
    assert parsed["tls_version"] == "TLS 1.3"

    # Verify ProtocolAnalyzer integration
    pa = ProtocolAnalyzer()
    benign_pkt = (
        Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:01")
        / IP(src="192.168.100.90", dst="93.184.216.34")
        / TCP(sport=55100, dport=443, flags="PA")
        / Raw(load=payload)
    )
    pinfo = pa.analyze_packet(benign_pkt, "192.168.100.90", "93.184.216.34").to_dict()
    assert pinfo.get("tls", {}).get("ja3_hash") == expected_md5

    # Verify malicious JA3 matching in ThreatIntelService + NIDSEngine without TLS decryption
    ti = get_threat_intel()
    tor_ja3_hit = ti.check_ja3("e7d705a3286e19ea42f587b344ee6865")
    assert tor_ja3_hit is not None and tor_ja3_hit["indicator_type"] == "JA3"

    # Register test malicious JA3 temporarily via isolated feed or check Tor JA3 via synthetic ClientHello
    # Build ClientHello whose exact JA3 MD5 matches e7d705a3286e19ea42f587b344ee6865 or add custom JA3 IOC
    clear_security_alerts()
    mal_payload = _build_tls_client_hello(
        client_version=0x0303,
        ciphers=[0x002F, 0x0035],
        extensions=[0x0000, 0x000A, 0x000B],
        curves=[0x0017],
        point_formats=[0x00],
        sni="c2-beacon.bad",
    )
    mal_ja3 = parse_tls_client_hello(mal_payload)["ja3_hash"]
    with tempfile.TemporaryDirectory() as tmpdir:
        feed_copy = os.path.join(tmpdir, "feeds.json")
        shutil.copy2(os.path.join(ROOT_DIR, "config", "threat_intel_feeds.json"), feed_copy)
        local_ti = ThreatIntelService(feed_file=feed_copy)
        assert local_ti.check_ja3("72a589da586844d7f0818ce684948eea") is not None
        local_ti.add_custom_indicator(
            mal_ja3,
            indicator_type="JA3",
            source="Unit Test SSLBL",
            category="TEST_MALWARE_JA3",
            severity="CRITICAL",
            description="Test malicious JA3 fingerprint",
        )
        with patch("src.core.engine.get_threat_intel", return_value=local_ti):
            eng = NIDSEngine(simulation_mode=False)
            mal_pkt = (
                Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:01")
                / IP(src="192.168.100.90", dst="93.184.216.34")
                / TCP(sport=55101, dport=443, flags="PA")
                / Raw(load=mal_payload)
            )
            res = eng.process_packet(mal_pkt)
            ti_match = res["analysis"].get("threat_intel")
            assert ti_match is not None and ti_match["indicator_type"] == "JA3"
            assert ti_match["indicator"] == mal_ja3
            alerts = load_alerts()
            assert any(a["alert_type"] == "THREAT_INTEL_MATCH" and a.get("ja3_hash") == mal_ja3 for a in alerts)

    print(f"[PASS] 1. Encrypted Traffic Analysis (JA3={expected_md5} + Malicious JA3 Feed Match)")


def test_abuseipdb_opt_in_cache_and_ratelimit():
    app_cfg = _read_json(APP_CONFIG_FILE, {})
    assert app_cfg.get("external_threat_intel_enabled") is False, (
        "external_threat_intel_enabled MUST be false by default in config/app_config.json"
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        cfg_path = os.path.join(tmpdir, "app_config.json")
        cache_path = os.path.join(tmpdir, "abuseipdb_cache.json")
        feed_path = os.path.join(tmpdir, "feeds.json")
        shutil.copy2(os.path.join(ROOT_DIR, "config", "threat_intel_feeds.json"), feed_path)

        # 1. Disabled by default -> 0 API calls
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump({"external_threat_intel_enabled": False, "abuseipdb_api_key": "dummy-key"}, f)

        ti_off = ThreatIntelService(feed_file=feed_path, app_config_file=cfg_path, abuseipdb_cache_file=cache_path)
        assert ti_off.is_external_intel_enabled() is False
        assert ti_off.lookup_abuseipdb("93.184.216.34") is None

        # 2. Enabled with API key -> HTTP call, disk cache hit on 2nd call, rate-limit protection
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump({"external_threat_intel_enabled": True, "abuseipdb_api_key": "test-api-key"}, f)

        ti_on = ThreatIntelService(feed_file=feed_path, app_config_file=cfg_path, abuseipdb_cache_file=cache_path)
        assert ti_on.is_external_intel_enabled() is True

        mock_resp_body = json.dumps({
            "data": {
                "ipAddress": "93.184.216.34",
                "abuseConfidenceScore": 92,
                "totalReports": 47,
                "countryCode": "DE",
                "isp": "Bulletproof Host GmbH",
                "usageType": "Data Center/Web Hosting/Transit",
                "isTor": False,
            }
        }).encode("utf-8")

        class _FakeResp(io.BytesIO):
            def __enter__(self):
                return self
            def __exit__(self, *args):
                self.close()

        call_count = 0

        def _fake_urlopen(_req, timeout=3.5):
            nonlocal call_count
            call_count += 1
            return _FakeResp(mock_resp_body)

        with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            r1 = ti_on.lookup_abuseipdb("93.184.216.34")
            assert r1 is not None and r1["abuseConfidenceScore"] == 92
            assert call_count == 1
            assert os.path.exists(cache_path), "AbuseIPDB cache must persist to disk"

            # 2nd lookup must hit cache (0 additional HTTP calls)
            r2 = ti_on.lookup_abuseipdb("93.184.216.34")
            assert r2 is not None and call_count == 1

            # check_ip must surface cached high-confidence AbuseIPDB hit
            hit = ti_on.check_ip("93.184.216.34")
            assert hit is not None and hit["indicator_type"] == "ABUSEIPDB_IP" and hit["severity"] == "CRITICAL"

            # Rate-limit protection: immediate forced lookup for another IP within min_interval (1s) is blocked
            r_rate = ti_on.lookup_abuseipdb("93.184.216.35", force_refresh=True)
            assert r_rate is None and call_count == 1

    print("[PASS] 2. Optional AbuseIPDB v2 Threat Intel (Disabled Default, Disk Cache & Rate-Limit Protection)")


def test_configurable_access_violation_ports():
    pol = get_active_policy()
    ports = set(pol.get("access_violation_ports", []))
    assert {22, 23, 80, 8080, 445, 3389}.issubset(ports), f"Unexpected default ACCESS_VIOLATION_PORTS: {ports}"

    clear_security_alerts()
    state_access_violation.clear()
    devices = load_devices()
    # Port 8080 burst > 15 SYNs should trigger ACCESS_VIOLATION under default policy
    for _ in range(17):
        pkt = IP(src="10.20.30.40", dst="192.168.100.90") / TCP(sport=51111, dport=8080, flags="S")
        detect_threats(pkt, devices)
    alerts = load_alerts()
    assert any(a["alert_type"] == "ACCESS_VIOLATION" and a.get("dst_port") == 8080 for a in alerts), (
        "Expected ACCESS_VIOLATION on configured port 8080"
    )
    print("[PASS] 3. Configurable ACCESS_VIOLATION_PORTS ({22, 23, 80, 8080, 445, 3389})")


def test_date_format_report_folders():
    from PySide6.QtGui import QFont
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication(sys.argv)
    if isinstance(app, QApplication):
        app.setFont(QFont("Segoe UI", 10))

    with tempfile.TemporaryDirectory() as tmpdir:
        exporter = ReportExporter(output_dir=tmpdir)
        today_str = datetime.now().strftime("%Y-%m-%d")
        for sub in ("csv", "html", "json", "pdf"):
            assert os.path.isdir(os.path.join(tmpdir, today_str, sub)), f"Missing daily format subfolder: {sub}"

        # Simulate a new date starting
        future_dt = datetime(2026, 12, 1, 10, 0, 0)
        future_dirs = exporter.ensure_date_format_dirs(future_dt)
        for sub in ("csv", "html", "json", "pdf"):
            assert os.path.isdir(future_dirs[sub]), f"New date did not auto-create subfolder {sub}"

        p_csv = exporter.export_csv(period="daily")
        p_html = exporter.export_html(period="daily")
        p_json = exporter.export_json(period="daily")
        p_pdf = exporter.export_pdf(period="daily")

        for fmt, path in (("csv", p_csv), ("html", p_html), ("json", p_json), ("pdf", p_pdf)):
            assert os.path.exists(path) and os.path.getsize(path) > 50
            norm = path.replace("\\", "/")
            assert f"/{today_str}/{fmt}/home_nids_v32_report_daily_" in norm, f"Unexpected path format: {norm}"

    print("[PASS] 4. Date + Format Report Folder Structure (reports/<YYYY-MM-DD>/<format>/home_nids_v32_report_...)")


def test_startup_timing_and_windows_toast_ui():
    # Measure clean cold-process Qt startup time (< 1.5s to first paint)
    probe_code = """
import os, sys, time
os.environ["HOME_NIDS_DISABLE_OS_TOAST"] = "1"
t0 = time.perf_counter()
from PySide6.QtWidgets import QApplication
from src.ui_qt.main_window import HomeNIDSQtMainWindow
os.environ["HOME_NIDS_DEFER_DB_MIGRATION"] = "1"
app = QApplication(sys.argv)
win = HomeNIDSQtMainWindow(auto_start_services=True)
win.show()
app.processEvents()
first_paint_ms = (time.perf_counter() - t0) * 1000.0
lazy_ok = (win._investigate_ws is None and win._network_ws is None and win._system_ws is None)
os.makedirs("reports/screenshots", exist_ok=True)
win.grab().save("reports/screenshots/v32_after_startup.png")
# Pump briefly so StartupMaintenanceWorker finishes off main thread
t_bg = time.perf_counter()
while not win.bridge.startup_diagnostics and (time.perf_counter() - t_bg) < 5.0:
    app.processEvents()
    time.sleep(0.02)
bg_diag = dict(win.bridge.startup_diagnostics)
win.bridge.shutdown()
win.close()
print(f"STARTUP_JSON:{first_paint_ms:.2f}|{lazy_ok}|{bool(bg_diag.get('audit_chain', {}).get('valid'))}|{len(bg_diag.get('interfaces', []))}")
"""
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=25,
    )
    assert proc.returncode == 0, f"Startup probe failed:\n{proc.stderr}\n{proc.stdout}"
    line = [l for l in proc.stdout.splitlines() if l.startswith("STARTUP_JSON:")][-1]
    ms_str, lazy_str, chain_str, iface_cnt = line.split(":", 1)[1].split("|")
    first_paint_ms = float(ms_str)
    assert first_paint_ms < 1500.0, f"Startup time {first_paint_ms:.1f}ms exceeded 1500ms budget!"
    assert lazy_str == "True", "Non-visible workspaces must be lazily deferred until after show"
    assert chain_str == "True", "Background StartupMaintenanceWorker must verify SHA-256 audit chain"
    print(
        f"[PASS] 5. Startup Optimization: First paint = {first_paint_ms:.1f} ms (< 1500 ms), "
        f"LazyWorkspaces=True, BackgroundAuditChain=VERIFIED, ScapyNICs={iface_cnt}"
    )

    # Test NotificationManager.send_toast(..., force=True) & SystemWorkspace button
    os.environ["HOME_NIDS_DISABLE_OS_TOAST"] = "1"
    nm = get_notification_manager()
    r1 = nm.send_toast("Unit Test Toast 1", "Cooldown bypass check", force=True, wait_for_delivery=True)
    r2 = nm.send_toast("Unit Test Toast 2", "Cooldown bypass check 2", force=True, wait_for_delivery=True)
    assert r1["recorded"] is True and r2["recorded"] is True
    assert "HOME_NIDS_DISABLE_OS_TOAST" in r1["reason"]

    # Also test real headless Windows Toast dispatch path when OS toast is NOT suppressed (mocking subprocess for deterministic CI check)
    prev_env = os.environ.pop("HOME_NIDS_DISABLE_OS_TOAST", None)
    try:
        NotificationManager.register_ui_toast_handler(None)
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(args=["powershell"], returncode=0, stdout="", stderr="")
            r_win = nm.send_toast("Real Path Check", "Verifying Windows NotifyIcon invocation", force=True, wait_for_delivery=True)
            assert r_win["toast_sent"] is True and r_win["delivered"] is True
            assert mock_run.called
    finally:
        if prev_env is not None:
            os.environ["HOME_NIDS_DISABLE_OS_TOAST"] = prev_env

    # Verify UI QSystemTrayIcon + Test Button in SystemWorkspace
    from PySide6.QtGui import QFont
    from PySide6.QtWidgets import QApplication, QSystemTrayIcon
    from src.ui_qt.main_window import HomeNIDSQtMainWindow

    app = QApplication.instance() or QApplication(sys.argv)
    app.setFont(QFont("Segoe UI", 10))
    win = HomeNIDSQtMainWindow(auto_start_services=False)
    win.show()
    assert not win.tray_icon.icon().isNull(), "QSystemTrayIcon must have a non-null QIcon for Windows Shell_NotifyIconW"
    assert NotificationManager.has_ui_toast_handler(), "HomeNIDSQtMainWindow must register QSystemTrayIcon toast handler"

    # Verify real QSystemTrayIcon.showMessage path with OS toast enabled (and mock showMessage to verify exact args)
    prev_env2 = os.environ.pop("HOME_NIDS_DISABLE_OS_TOAST", None)
    try:
        win.switch_workspace("system")
        sys_ws = win.system_ws
        sys_ws.tabs.setCurrentIndex(1)
        assert sys_ws.btn_test_toast.text() == "Test Windows Alert (OS Toast)"

        with patch.object(win.tray_icon, "showMessage", wraps=win.tray_icon.showMessage) as mock_show_msg:
            sys_ws.btn_test_toast.click()
            app.processEvents()
            if QSystemTrayIcon.isSystemTrayAvailable() and QSystemTrayIcon.supportsMessages():
                assert mock_show_msg.called, "Expected QSystemTrayIcon.showMessage to be invoked on button click"
                args, _kwargs = mock_show_msg.call_args
                assert args[2] == QSystemTrayIcon.MessageIcon.Warning and args[3] == 5000
                assert "SUCCEEDED" in sys_ws.toast_status_lbl.text()
    finally:
        if prev_env2 is not None:
            os.environ["HOME_NIDS_DISABLE_OS_TOAST"] = prev_env2

    status_txt = sys_ws.toast_status_lbl.text()
    assert "OS Toast Status:" in status_txt
    latest_audits = get_db().query_audit_logs(limit=5)
    assert any(
        a["action_type"] == "NOTIFICATION_TEST" and "[TEST NOTIFICATION]" in a["details"]
        for a in latest_audits
    ), "Expected NOTIFICATION_TEST audit log entry marked as test notification"

    shot_path = os.path.join(ROOT_DIR, "reports", "screenshots", "v32_system_toast_test.png")
    win.grab().save(shot_path)
    win.bridge.shutdown()
    win.close()
    app.processEvents()
    assert not NotificationManager.has_ui_toast_handler(), "Window close must unregister UI toast handler"
    print(f"[PASS] 6. Windows Alert Toast Button, QSystemTrayIcon & Audit Trail Verified -> {shot_path}")


if __name__ == "__main__":
    print("=" * 76)
    print("HOME-NIDS v3.2 - FEATURE, PERFORMANCE, REPORT & TOAST VERIFICATION")
    print("=" * 76)
    test_ja3_fingerprinting_and_threat_intel()
    test_abuseipdb_opt_in_cache_and_ratelimit()
    test_configurable_access_violation_ports()
    test_date_format_report_folders()
    test_startup_timing_and_windows_toast_ui()
    print("=" * 76)
    print("ALL HOME-NIDS v3.2 FEATURE CHECKS PASSED")
    print("=" * 76)
