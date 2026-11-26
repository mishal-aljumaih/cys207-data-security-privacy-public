"""
Home-NIDS v3.0 - Unified Entry Point (PySide6 Qt 6 Default + Legacy Tkinter Rollback)
=====================================================================================
Usage:
  python main.py             -> Launch PySide6 (Qt 6) Commercial Charcoal Desktop UI (Default after Stage E sign-off)
  python main.py --ui qt     -> Explicitly launch PySide6 (Qt 6) Desktop UI
  python main.py --ui tk     -> Rollback / launch Legacy Tkinter UI (100% preserved)
  python main.py --cli       -> Run Headless Packet Capture Engine
  python main.py --export    -> Export HTML, JSON, and CSV Reports
  python main.py --test      -> Run All 8 Verification Test Suites (5 Backend + 3 PySide6 UI Stages)
"""

import argparse
import os
import subprocess
import sys

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)


def run_all_tests() -> int:
    """Execute all backend and PySide6 verification test suites in tests/."""
    test_files = [
        "tests/verify_logic.py",
        "tests/test_threats.py",
        "tests/test_all_devices.py",
        "tests/comprehensive_security_test.py",
        "tests/test_v2_all.py",
        "tests/test_qt_stage_b.py",
        "tests/test_qt_stage_c.py",
        "tests/test_qt_stage_d_e.py",
        "tests/test_v31_phase1.py",
        "tests/test_v31_phase2.py",
        "tests/test_v32_features.py",
        "tests/test_v32_ml_fp_benchmark.py",
    ]
    print("=" * 72)
    print(f"HOME-NIDS v3.2 - RUNNING ALL {len(test_files)} VERIFICATION SUITES (BACKEND + QT 6 UI)")
    print("=" * 72)

    failures = 0
    for rel_path in test_files:
        full_path = os.path.join(ROOT_DIR, rel_path)
        if not os.path.exists(full_path):
            print(f"[SKIP] {rel_path} (not found)")
            continue
        print(f"\n>>> Running {rel_path}...")
        result = subprocess.run([sys.executable, full_path], cwd=ROOT_DIR)
        if result.returncode != 0:
            print(f"[FAIL] {rel_path} exited with code {result.returncode}")
            failures += 1
        else:
            print(f"[PASS] {rel_path}")

    print("\n" + "=" * 72)
    if failures == 0:
        print(f"ALL {len(test_files)} TEST SUITES PASSED (Home-NIDS v3.2 Qt 6 + Backend)")
    else:
        print(f"{failures} TEST SUITE(S) FAILED")
    print("=" * 72)
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(
        description="Home-NIDS v3.0 - Hybrid Rule + AI/ML + DPI Network Intrusion Detection System"
    )
    parser.add_argument(
        "--ui",
        choices=("qt", "tk"),
        default="qt",
        help="Select desktop UI framework: 'qt' (PySide6 default) or 'tk' (legacy Tkinter rollback)",
    )
    parser.add_argument("--cli", action="store_true", help="Run headless packet capture engine in terminal")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-packet console logging in CLI mode")
    parser.add_argument("--export", action="store_true", help="Export HTML, JSON, and CSV assessment reports")
    parser.add_argument("--test", action="store_true", help="Run all 8 verification test suites")
    parser.add_argument("--migrate-db", action="store_true", help="Migrate historical JSON files into SQLite")
    parser.add_argument("--verify-db", action="store_true", help="Verify SQLite schema, integrity, and record counts")
    parser.add_argument("--rollback-db", action="store_true", help="Rollback SQLite to pre-migration JSON backup")
    args = parser.parse_args()

    # handle database helper flags first before starting the UI or capture engine
    if args.migrate_db:
        from src.models.database import get_db
        print("Migrating JSON history to SQLite:", get_db().migrate_json_to_sqlite())
        return

    if args.verify_db:
        from src.models.database import get_db
        print("SQLite Verification:", get_db().verify_integrity())
        return

    if args.rollback_db:
        from src.models.database import get_db
        print("SQLite Rollback:", get_db().rollback_to_json_backup())
        return

    if args.test:
        sys.exit(run_all_tests())

    if args.export:
        from src.models.report_exporter import ReportExporter
        exporter = ReportExporter()
        print("Exporting Home-NIDS v3.0 Reports...")
        print("  HTML ->", exporter.export_html())
        print("  JSON ->", exporter.export_json())
        print("  CSV  ->", exporter.export_csv())
        return

    if args.cli:
        from src.core.engine import start_engine
        start_engine(quiet=args.quiet)
        return

    # default to the PySide6 (Qt 6) UI, with --ui tk as a fallback option
    if args.ui == "tk":
        from src.ui.main_window import launch_gui
        launch_gui()
    else:
        from src.ui_qt.main_window import launch_qt_gui
        launch_qt_gui()


if __name__ == "__main__":
    main()
