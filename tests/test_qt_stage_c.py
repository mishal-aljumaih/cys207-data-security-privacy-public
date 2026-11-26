"""
Home-NIDS v3.0 - Stage C Verification Suite (All 4 Master-Detail Workspaces)
============================================================================
Verifies and captures actual screenshots of:
1. Workspace A: Monitor (`MonitorWorkspace`)
2. Workspace B: Investigate (`InvestigateWorkspace`)
3. Workspace C: Network & Devices (`NetworkWorkspace`)
4. Workspace D: System & Router (`SystemWorkspace`)
"""

import os
import shutil
import sys
import time

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

os.environ["HOME_NIDS_DISABLE_OS_TOAST"] = "1"

from PySide6.QtGui import QFont
from PySide6.QtWidgets import QApplication

from src.ui_qt.main_window import HomeNIDSQtMainWindow


def _save_screenshot(win: HomeNIDSQtMainWindow, app: QApplication, filename: str) -> str:
    for _ in range(10):
        app.processEvents()
        time.sleep(0.02)
    out_dir = os.path.join(ROOT_DIR, "reports", "screenshots")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, filename)
    win.grab().save(path)
    return path


def run_stage_c_verification():
    print("=" * 72)
    print("HOME-NIDS v3.0 - STAGE C 4-WORKSPACE MASTER-DETAIL VERIFICATION")
    print("=" * 72)

    app = QApplication.instance() or QApplication(sys.argv)
    app.setFont(QFont("Segoe UI", 10))

    win = HomeNIDSQtMainWindow(auto_start_services=True)
    win.show()

    # Start simulation so real-time charts, tables, and logs are actively populated
    win.bridge.start_simulation()
    t0 = time.perf_counter()
    while (time.perf_counter() - t0) < 5.0:
        app.processEvents()
        if (time.perf_counter() - t0) >= 2.8 and win.monitor_ws.incident_table.rowCount() >= 1:
            break
        time.sleep(0.02)

    # 1. Verify Workspace A: Monitor
    win.switch_workspace("monitor")
    p_mon = _save_screenshot(win, app, "qt_stage_c_monitor.png")
    assert win.monitor_ws.factors_table.rowCount() == 5, "Expected 5 security score factors in Monitor"
    assert win.monitor_ws.incident_table.rowCount() >= 1, "Expected incident rows in Monitor"
    print(
        f"[PASS] Workspace A (Monitor): incidents={win.monitor_ws.incident_table.rowCount()}, "
        f"factors={win.monitor_ws.factors_table.rowCount()} -> {p_mon}"
    )

    # 2. Verify Workspace B: Investigate
    win.switch_workspace("investigate")
    if win.investigate_ws.alert_table.rowCount() > 0:
        win.investigate_ws.alert_table.selectRow(0)
    p_inv = _save_screenshot(win, app, "qt_stage_c_investigate.png")
    explain_text = win.investigate_ws.explain_box.toPlainText()
    assert "1. WHAT HAPPENED" in explain_text and "10. RECOMMENDED RESPONSE" in explain_text, (
        "Expected 10-point explainability report in Investigate inspector"
    )
    print(
        f"[PASS] Workspace B (Investigate): alerts={win.investigate_ws.alert_table.rowCount()}, "
        f"correlated_incidents={win.investigate_ws.corr_table.rowCount()}, "
        f"dpi_rows={win.investigate_ws.dpi_table.rowCount()} -> {p_inv}"
    )

    # 3. Verify Workspace C: Network & Devices
    win.switch_workspace("network")
    if win.network_ws.device_table.rowCount() > 0:
        win.network_ws.device_table.selectRow(0)
    p_net = _save_screenshot(win, app, "qt_stage_c_network.png")
    assert win.network_ws.device_table.rowCount() >= 1, "Expected discovered/registered devices in NetworkWorkspace"
    assert len(win.network_ws.topology_canvas._node_positions) >= 2, "Expected gateway + device nodes on topology canvas"
    print(
        f"[PASS] Workspace C (Network & Devices): devices={win.network_ws.device_table.rowCount()}, "
        f"topology_nodes={len(win.network_ws.topology_canvas._node_positions)}, "
        f"history_rows={win.network_ws.history_table.rowCount()} -> {p_net}"
    )

    # 4. Verify Workspace D: System & Router
    win.switch_workspace("system")
    win.system_ws.tabs.setCurrentIndex(0)
    p_sys = _save_screenshot(win, app, "qt_stage_c_system.png")
    assert win.system_ws.router_table.rowCount() == 8, "Expected 8 router telemetry fields in SystemWorkspace"
    assert win.system_ws.audit_table.rowCount() >= 1, "Expected audit log entries in SystemWorkspace"
    print(
        f"[PASS] Workspace D (System & Router): router_fields={win.system_ws.router_table.rowCount()}, "
        f"notifications={win.system_ws.notif_table.rowCount()}, "
        f"audit_logs={win.system_ws.audit_table.rowCount()} -> {p_sys}"
    )

    # Clean shutdown
    win.bridge.stop_capture()
    win.close()
    app.processEvents()
    print("=" * 72)
    print("ALL STAGE C 4-WORKSPACE CHECKS PASSED")
    print("=" * 72)


if __name__ == "__main__":
    run_stage_c_verification()
