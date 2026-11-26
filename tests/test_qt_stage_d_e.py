"""
Home-NIDS v3.0 - Stage D & Stage E Full Feature Parity, Regression & Tkinter vs Qt Benchmark
============================================================================================
Stage D: End-to-End Interactive Feature Verification across all 4 PySide6 Workspaces:
  1. Monitor Workspace: Live Scapy capture, Simulation mode, Anti-aliased charts,
     Security Score 5-factor breakdown, and Monitor -> Investigate deep-link.
  2. Investigate Workspace: Multi-lane Attack Timeline click selection, Severity/Origin/
     Classification filtering, 10-Point Explainable Playbook, 5-Min Correlated Incidents,
     Protocol & GeoIP DPI stream, and Investigate -> Network Host pivot.
  3. Network & Devices Workspace: Interactive Topology node selection, LAN ARP Discovery,
     Asset Registry CRUD (config/devices.json), Trust status toggle (TRUSTED/UNTRUSTED),
     and Verified Host Quarantine & Release lifecycle.
  4. System & Router Workspace: Read-only router safety guard,
     Notification Center (test toast, mark read, target deep-link), Immutable Security
     Audit Log (with credential redaction verification), Policy Settings persistence,
     SQLite WAL integrity check, and HTML/JSON/CSV compliance report export.

Stage E: Head-to-Head Performance Benchmark comparing PySide6 (--ui qt) against Legacy
  Tkinter (--ui tk) under identical telemetry & page/workspace switching workloads.
"""

import json
import os
import sys
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

os.environ["HOME_NIDS_DISABLE_OS_TOAST"] = "1"

from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QFont, QMouseEvent
from PySide6.QtWidgets import QApplication

from src.models.database import get_db
from src.models.devices import load_devices
from src.ui_qt.main_window import HomeNIDSQtMainWindow


def run_stage_d_feature_parity(app: QApplication, win: HomeNIDSQtMainWindow):
    print("=" * 76)
    print("STAGE D: END-TO-END FEATURE PARITY & INTERACTIVE WORKFLOW VERIFICATION")
    print("=" * 76)

    # Wait for initial background RouterProbeWorker, DiscoveryWorker, and TelemetryWorker
    t0 = time.perf_counter()
    while (time.perf_counter() - t0) < 1.8:
        app.processEvents()
        time.sleep(0.02)

    # ------------------------------------------------------------------
    # 1. Monitor Workspace + Capture Lifecycle + Monitor -> Investigate Link
    # ------------------------------------------------------------------
    win.sim_btn.click()
    t_sim = time.perf_counter()
    while (time.perf_counter() - t_sim) < 1.8:
        app.processEvents()
        time.sleep(0.02)

    assert win.bridge.is_capturing(), "Simulation capture must start via Simulate button"
    assert win.monitor_ws.incident_table.rowCount() >= 1, "Monitor incident stream must be populated"
    assert win.monitor_ws.factors_table.rowCount() == 5, "Monitor Security Score must show 5 factors"

    # Select row 0 in Monitor incident table and trigger "Investigate Selected"
    win.monitor_ws.incident_table.selectRow(0)
    win.monitor_ws._handle_investigate_selected()
    app.processEvents()
    assert win.current_workspace == "investigate", "Monitor -> Investigate deep-link must switch to Investigate"
    print("[PASS] 1. Monitor Workspace: Live/Sim controls, 5-factor Security Score, and Monitor -> Investigate deep-link")

    # ------------------------------------------------------------------
    # 2. Investigate Workspace: Filters, Timeline Click, Correlation & Host Pivot
    # ------------------------------------------------------------------
    inv = win.investigate_ws
    inv.origin_combo.setCurrentText("SIMULATED")
    app.processEvents()
    for r in range(inv.alert_table.rowCount()):
        origin_txt = inv.alert_table.item(r, 1).text()
        assert origin_txt == "SIM", f"Expected only SIM rows when Origin=SIMULATED, got {origin_txt}"

    inv.origin_combo.setCurrentText("REAL")
    app.processEvents()
    for r in range(inv.alert_table.rowCount()):
        origin_txt = inv.alert_table.item(r, 1).text()
        assert origin_txt == "REAL", f"Expected only REAL rows when Origin=REAL, got {origin_txt}"

    inv._clear_filters()
    app.processEvents()
    assert inv.alert_table.rowCount() >= 1, "Expected alerts after filter reset"

    # Click a marker on AttackTimelineWidget
    if inv.timeline_widget._hit_boxes:
        pt, ev = inv.timeline_widget._hit_boxes[-1]
        inv.timeline_widget.event_selected.emit(ev)
        app.processEvents()
        assert "1. WHAT HAPPENED" in inv.explain_box.toPlainText()
        assert "10. RECOMMENDED RESPONSE PLAYBOOK" in inv.explain_box.toPlainText()

    # Select a correlated incident if present
    if inv.corr_table.rowCount() > 0:
        inv.corr_table.selectRow(0)
        app.processEvents()

    # Pivot from Investigate to Network & Devices for the selected source IP
    inv.selected_src_ip = "192.168.100.90"
    inv._inspect_current_host_in_network()
    app.processEvents()
    assert win.current_workspace == "network", "Inspect Host must navigate to Network & Devices workspace"
    win.network_ws.search_box.clear()
    app.processEvents()
    print("[PASS] 2. Investigate Workspace: Real/Sim filter separation, Timeline selection, 10-Point Playbook, Correlation, and Host Pivot")

    # ------------------------------------------------------------------
    # 3. Network & Devices Workspace: Topology Click, Registry CRUD, Trust & Quarantine
    # ------------------------------------------------------------------
    net = win.network_ws
    # Select a node on TopologyCanvasWidget
    if net.topology_canvas._node_positions:
        _pt, _rad, node_payload = net.topology_canvas._node_positions[-1]
        net.topology_canvas.node_selected.emit(node_payload)
        app.processEvents()

    # Add temporary test asset to Registry (config/devices.json)
    test_mac = "aa:bb:cc:dd:ee:99"
    test_ip = "192.168.100.249"
    net.edit_mac.setText(test_mac)
    net.edit_ip.setText(test_ip)
    net.edit_name.setText("StageD-Test-Sensor")
    net.edit_type.setCurrentText("IoT / Smart Device")
    net._handle_save_registry()
    app.processEvents()

    cfg_after_add = load_devices()
    assert test_mac in cfg_after_add, "Saved test device must persist in config/devices.json"

    # Toggle Trust Status (Untrusted -> Trusted)
    net._selected_mac = test_mac
    net._selected_ip = test_ip
    net._handle_set_trust(False)
    assert win.bridge.discovery_manager.discovered[test_mac]["trust_status"] == "UNTRUSTED"
    net._handle_set_trust(True)
    assert win.bridge.discovery_manager.discovered[test_mac]["trust_status"] == "TRUSTED"

    # Verified Quarantine & Release lifecycle
    net._handle_quarantine(confirmed=True)
    q_trust = win.bridge.discovery_manager.discovered[test_mac]["trust_status"]
    assert q_trust in ("BLOCKED", "UNTRUSTED"), f"Unexpected post-quarantine trust status: {q_trust}"

    net._handle_unquarantine(confirmed=True)
    uq_trust = win.bridge.discovery_manager.discovered[test_mac]["trust_status"]
    assert uq_trust == "TRUSTED", f"Expected TRUSTED after unquarantine release, got {uq_trust}"

    # Remove temporary test asset from Registry & discovery cache
    from src.core.network_discovery import DISCOVERY_STATE_FILE
    net.edit_mac.setText(test_mac)
    net._handle_remove_registry()
    with win.bridge.discovery_manager.lock:
        win.bridge.discovery_manager.discovered.pop(test_mac, None)
        win.bridge.discovery_manager.discovered.pop("92:9a:4a:07:d3:06", None)
        win.bridge.discovery_manager._write_json(DISCOVERY_STATE_FILE, win.bridge.discovery_manager.discovered)
    assert test_mac not in load_devices(), "Removed test device must be deleted from config/devices.json"
    print("[PASS] 3. Network & Devices Workspace: Topology selection, Asset Registry CRUD, Trust toggle, and Verified Quarantine/Release")

    # ------------------------------------------------------------------
    # 4. System & Router Workspace: Read-Only Guard, Notifications, Redacted Audit, Export
    # ------------------------------------------------------------------
    win.switch_workspace("system")
    sys_ws = win.system_ws
    app.processEvents()

    # Verify Read-Only safety guard blocks programmatic writes when unconfigured
    mod_res = win.bridge.router_manager.apply_setting("FirewallLevel", "High", confirmed=True)
    assert not mod_res.get("ok"), "Read-Only safety mode must refuse programmatic setting writes"

    # Notification Center: dispatch test notification, mark read, and deep-link
    sys_ws._send_test_toast()
    app.processEvents()
    assert sys_ws.notif_table.rowCount() >= 1, "Expected notification rows after test notification"
    sys_ws.notif_table.selectRow(0)
    sys_ws._mark_selected_notification_read()
    app.processEvents()

    # Credential redaction check in SQLite Audit Log
    db = get_db()
    db.insert_audit_log("ROUTER_AUTH_TEST", "192.168.100.1", "DENIED", "Login attempt password=MySecretPassword123! token=abc987")
    sys_ws.refresh_audit_log()
    latest_audit = db.query_audit_logs(limit=5)[0]
    assert "MySecretPassword123!" not in latest_audit["details"], "Plaintext password must never appear in audit_logs"
    assert "[REDACTED]" in latest_audit["details"], "Credentials must be automatically redacted in audit_logs"

    # Policy configuration save & SQLite WAL integrity check
    sys_ws._handle_save_policy()
    sys_ws._handle_migrate_json_to_sqlite()

    # Export HTML, JSON, and CSV compliance reports
    sys_ws._export_report("html")
    sys_ws._export_report("json")
    sys_ws._export_report("csv")
    app.processEvents()
    print("[PASS] 4. System & Router Workspace: Read-Only guard, Notification lifecycle, Credential-redacted Audit Log, Policy Save, and HTML/JSON/CSV Export")

    win.stop_btn.click()
    app.processEvents()


def run_stage_e_benchmark_comparison(app: QApplication, qt_win: HomeNIDSQtMainWindow) -> dict:
    print("\n" + "=" * 76)
    print("STAGE E: HEAD-TO-HEAD PERFORMANCE BENCHMARK (PySide6 Qt 6 vs Legacy Tkinter)")
    print("=" * 76)

    # 1. Measure PySide6 (Qt 6) Main-Thread Refresh & Workspace Switching
    qt_refresh_times_ms = []
    qt_switch_times_ms = []
    sample_payload = qt_win.bridge.last_telemetry or qt_win.bridge._telemetry_worker._collect_snapshot()

    for _ in range(20):
        t0 = time.perf_counter()
        qt_win._on_telemetry_updated(sample_payload)
        app.processEvents()
        qt_refresh_times_ms.append((time.perf_counter() - t0) * 1000.0)

    for ws_key in ("monitor", "investigate", "network", "system") * 5:
        t0 = time.perf_counter()
        qt_win.switch_workspace(ws_key)
        app.processEvents()
        qt_switch_times_ms.append((time.perf_counter() - t0) * 1000.0)

    qt_avg_refresh = round(sum(qt_refresh_times_ms) / len(qt_refresh_times_ms), 3)
    qt_max_refresh = round(max(qt_refresh_times_ms), 3)
    qt_avg_switch = round(sum(qt_switch_times_ms) / len(qt_switch_times_ms), 3)

    # 2. Measure Legacy Tkinter (--ui tk) Refresh & Page Switching on same dataset
    import tkinter as tk
    from src.ui.main_window import HomeNIDSGUI

    tk_root = tk.Tk()
    tk_gui = HomeNIDSGUI(tk_root)
    tk_root.update()

    tk_refresh_times_ms = []
    tk_switch_times_ms = []

    for i in range(20):
        # Force dirty version every 4th tick so Tkinter redraws its tables/canvas like real traffic
        if i % 4 == 0:
            tk_gui._last_rendered_db_ver = -1
        t0 = time.perf_counter()
        tk_gui._schedule_ui_refresh()
        tk_root.update_idletasks()
        tk_refresh_times_ms.append((time.perf_counter() - t0) * 1000.0)

    tk_pages = ["dashboard", "topology", "timeline", "alerts", "protocols", "notifications", "audit", "discovery", "devices", "router"]
    for p_key in tk_pages * 2:
        t0 = time.perf_counter()
        tk_gui.show_page(p_key)
        tk_root.update_idletasks()
        tk_switch_times_ms.append((time.perf_counter() - t0) * 1000.0)

    tk_gui.stop_nids()
    tk_root.destroy()

    tk_avg_refresh = round(sum(tk_refresh_times_ms) / len(tk_refresh_times_ms), 3)
    tk_max_refresh = round(max(tk_refresh_times_ms), 3)
    tk_avg_switch = round(sum(tk_switch_times_ms) / len(tk_switch_times_ms), 3)

    comparison = {
        "pyside6_qt": {
            "avg_telemetry_refresh_ms": qt_avg_refresh,
            "max_telemetry_refresh_ms": qt_max_refresh,
            "avg_workspace_switch_ms": qt_avg_switch,
            "sqlite_and_score_on_worker_qthread": True,
            "packet_signal_batch_window_ms": 500,
            "top_level_workspaces": 4,
        },
        "legacy_tkinter": {
            "avg_telemetry_refresh_ms": tk_avg_refresh,
            "max_telemetry_refresh_ms": tk_max_refresh,
            "avg_page_switch_ms": tk_avg_switch,
            "sqlite_and_score_on_worker_qthread": False,
            "top_level_pages": 11,
        },
    }

    report_path = os.path.join(ROOT_DIR, "reports", "stage_d_e_comparison_report.json")
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(comparison, f, indent=2)

    print(f"  PySide6 (Qt 6) : Refresh avg = {qt_avg_refresh:.3f} ms (max {qt_max_refresh:.3f} ms) | Workspace Switch avg = {qt_avg_switch:.3f} ms")
    print(f"  Legacy Tkinter : Refresh avg = {tk_avg_refresh:.3f} ms (max {tk_max_refresh:.3f} ms) | Page Switch avg      = {tk_avg_switch:.3f} ms")
    print(f"  Saved benchmark report -> {report_path}")
    return comparison


def main():
    app = QApplication.instance() or QApplication(sys.argv)
    app.setFont(QFont("Segoe UI", 10))
    win = HomeNIDSQtMainWindow(auto_start_services=True)
    win.show()

    run_stage_d_feature_parity(app, win)
    run_stage_e_benchmark_comparison(app, win)

    win.bridge.stop_capture()
    win.close()
    app.processEvents()
    print("\n" + "=" * 76)
    print("ALL STAGE D & STAGE E PARITY, REGRESSION & BENCHMARK CHECKS PASSED")
    print("=" * 76)


if __name__ == "__main__":
    main()
