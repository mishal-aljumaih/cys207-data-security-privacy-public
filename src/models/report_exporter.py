"""
Home-NIDS v3.1 - Compliance & Forensics Report Exporter (Phase 2)
=================================================================
Exports comprehensive security posture, trend history, device risk,
bandwidth, alerts, DNS, protocol, audit chain, and geolocation reports in:
- Styled Dark HTML (`export_html`)
- Native PDF (`export_pdf` via PySide6 QPdfWriter + QTextDocument)
- Structured JSON (`export_json`)
- Multi-Section CSV (`export_csv`)

Supports time-window filtering (`period="all"`, `"daily"` [last 24h], `"weekly"` [last 7d]).
"""

import csv
from datetime import datetime, timedelta
import html
import json
import os
import sys
from typing import Any, Dict, List, Optional

from .database import get_db
from .devices import load_devices
from .storage import (
    PROJECT_ROOT,
    load_alerts,
    load_bandwidth_data,
    load_dns_data,
    load_engine_stats,
    load_protocol_events,
)

REPORTS_DIR = os.path.join(PROJECT_ROOT, "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)


def _filter_by_period(items: List[Dict[str, Any]], period: str, ts_key: str = "timestamp") -> List[Dict[str, Any]]:
    p = str(period or "all").lower()
    if p in ("all", "all_history", ""):
        return list(items)
    now = datetime.now()
    cutoff = now - (timedelta(days=1) if p in ("daily", "24h", "day") else timedelta(days=7))
    out: List[Dict[str, Any]] = []
    for item in items:
        raw_ts = str(item.get(ts_key, "") or "").strip()
        if not raw_ts:
            out.append(item)
            continue
        try:
            dt = datetime.fromisoformat(raw_ts[:19])
            if dt >= cutoff:
                out.append(item)
        except Exception:
            out.append(item)
    return out


class ReportExporter:
    """Generates JSON, CSV, HTML, and native PDF reports for Home-NIDS v3.2."""

    FORMAT_SUBFOLDERS = ("csv", "html", "json", "pdf")

    def __init__(self, output_dir: Optional[str] = None):
        self.output_dir = output_dir or REPORTS_DIR
        os.makedirs(self.output_dir, exist_ok=True)
        self.ensure_date_format_dirs()

    def ensure_date_format_dirs(self, dt: Optional[datetime] = None) -> Dict[str, str]:
        """
        Ensure `reports/<YYYY-MM-DD>/{csv,html,json,pdf}/` exists for the given date.
        Automatically creates the daily root folder and all four format subfolders whenever
        a new date starts.
        """
        now = dt or datetime.now()
        date_str = now.strftime("%Y-%m-%d")
        date_root = os.path.join(self.output_dir, date_str)
        os.makedirs(date_root, exist_ok=True)
        paths: Dict[str, str] = {"date_dir": date_root}
        for fmt in self.FORMAT_SUBFOLDERS:
            sub = os.path.join(date_root, fmt)
            os.makedirs(sub, exist_ok=True)
            paths[fmt] = sub
        return paths

    def _build_default_filepath(
        self,
        fmt: str,
        period: str = "all",
        dt: Optional[datetime] = None,
    ) -> str:
        # organize exported reports by date and format (e.g., reports/2026-11-26/pdf/...)
        now = dt or datetime.now()
        fmt_clean = str(fmt).lower().lstrip(".")
        dirs = self.ensure_date_format_dirs(now)
        target_dir = dirs.get(fmt_clean) or os.path.join(dirs["date_dir"], fmt_clean)
        os.makedirs(target_dir, exist_ok=True)
        stamp = now.strftime("%Y%m%d_%H%M%S")
        safe_period = str(period or "all").lower()
        return os.path.join(target_dir, f"home_nids_v32_report_{safe_period}_{stamp}.{fmt_clean}")

    def collect_report_payload(self, period: str = "all") -> Dict[str, Any]:
        """Gather runtime metrics, Security Score trends, device risks, alerts, DNS, audit chain, and GeoIP."""
        devices_cfg = load_devices()
        bandwidth = load_bandwidth_data()
        all_alerts = load_alerts()
        alerts = _filter_by_period(all_alerts, period)
        dns_queries = _filter_by_period(load_dns_data(), period)
        protocols = _filter_by_period(load_protocol_events(), period)
        stats = load_engine_stats()
        db = get_db()

        audit_logs = _filter_by_period(db.query_audit_logs(limit=200), period)
        audit_chain_status = db.verify_audit_chain()
        suppressed_rules = db.query_suppressed_rules()

        from src.core.network_discovery import DISCOVERY_STATE_FILE, NetworkDiscoveryManager
        from src.core.router_manager import ROUTER_CONFIG_FILE
        from src.core.security_score import SecurityScoreEngine

        disc_map = NetworkDiscoveryManager._read_json(DISCOVERY_STATE_FILE, {})
        router_cfg = NetworkDiscoveryManager._read_json(ROUTER_CONFIG_FILE, {})

        score_engine = SecurityScoreEngine()
        score_eval = score_engine.evaluate(
            alerts=alerts,
            discovered_devices=disc_map if isinstance(disc_map, dict) else {},
            registered_devices=devices_cfg if isinstance(devices_cfg, dict) else {},
            router_info=router_cfg if isinstance(router_cfg, dict) else {},
            engine_stats=stats if isinstance(stats, dict) else {},
        )

        # Compute per-device risk summary
        device_risks = {}
        if isinstance(disc_map, dict):
            for mac, d_rec in disc_map.items():
                if isinstance(d_rec, dict):
                    device_risks[mac] = NetworkDiscoveryManager.calculate_device_risk(d_rec, alerts)

        geo_file = os.path.join(PROJECT_ROOT, "data", "geolocation.json")
        geolocation = {}
        if os.path.exists(geo_file):
            try:
                with open(geo_file, "r", encoding="utf-8") as f:
                    geolocation = json.load(f)
            except Exception:
                geolocation = {}

        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        status_counts = {"OPEN": 0, "INVESTIGATING": 0, "RESOLVED": 0, "FALSE_POSITIVE": 0}
        real_alerts = 0
        simulated_alerts = 0
        for alert in alerts:
            st = str(alert.get("status", "OPEN")).upper()
            status_counts[st] = status_counts.get(st, 0) + 1
            if alert.get("is_simulated"):
                simulated_alerts += 1
            else:
                real_alerts += 1
                sev = str(alert.get("severity", "LOW")).upper()
                severity_counts[sev] = severity_counts.get(sev, 0) + 1

        total_bytes = sum(d.get("total_bytes", 0) for d in bandwidth.values())
        if not total_bytes:
            total_bytes = stats.get("bytes_total", 0)

        period_label = {
            "all": "All Historical Data",
            "daily": "Daily Report (Last 24 Hours)",
            "weekly": "Weekly Report (Last 7 Days)",
        }.get(str(period or "all").lower(), str(period))

        return {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "system": "Home-NIDS v3.1 — Commercial Qt 6 Security & Network Forensics Suite",
            "report_period": period_label,
            "summary": {
                "security_score": score_eval.get("score", 100),
                "security_grade": score_eval.get("grade", "STRONG"),
                "telemetry_completeness": score_eval.get("completeness", ""),
                "registered_devices": len(devices_cfg),
                "discovered_lan_devices": len(disc_map) if isinstance(disc_map, dict) else 0,
                "active_devices": len(bandwidth),
                "packets_captured": stats.get("packets_captured", 0),
                "total_bytes": total_bytes,
                "total_mb": round(total_bytes / (1024 * 1024), 4),
                "total_alerts": len(alerts),
                "real_alerts": real_alerts,
                "simulated_alerts": simulated_alerts,
                "severity_breakdown": severity_counts,
                "alert_status_breakdown": status_counts,
                "suppressed_false_positive_rules": len(suppressed_rules),
                "dns_queries_logged": len(dns_queries),
                "protocol_events_logged": len(protocols),
                "audit_chain_verified": audit_chain_status.get("valid", True),
                "audit_entries_checked": audit_chain_status.get("checked_entries", 0),
                "external_ips_geolocated": len(
                    [g for g in geolocation.values() if isinstance(g, dict) and not g.get("is_private", False)]
                ),
            },
            "security_posture": score_eval,
            "device_risks": device_risks,
            "discovered_devices": disc_map,
            "audit_chain": audit_chain_status,
            "audit_logs": audit_logs[:50],
            "suppressed_rules": suppressed_rules,
            "engine_stats": stats,
            "devices": devices_cfg,
            "bandwidth": bandwidth,
            "security_alerts": alerts,
            "dns_queries": dns_queries,
            "protocol_events": protocols,
            "geolocation": geolocation,
        }

    def export_json(self, filepath: Optional[str] = None, period: str = "all") -> str:
        """Export full v3.2 report payload to a JSON file under reports/<YYYY-MM-DD>/json/."""
        payload = self.collect_report_payload(period=period)
        if not filepath:
            filepath = self._build_default_filepath("json", period=period)

        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=4, ensure_ascii=False)
        return filepath

    def export_csv(self, filepath: Optional[str] = None, period: str = "all") -> str:
        """Export executive summary, security score trends, device bandwidth/risk, and alerts to CSV."""
        payload = self.collect_report_payload(period=period)
        if not filepath:
            filepath = self._build_default_filepath("csv", period=period)

        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)

            writer.writerow(["=== HOME-NIDS v3.1 EXECUTIVE SUMMARY ==="])
            writer.writerow(["Generated At", payload["generated_at"]])
            writer.writerow(["Report Period", payload["report_period"]])
            for k, v in payload["summary"].items():
                writer.writerow([k, json.dumps(v) if isinstance(v, dict) else v])
            writer.writerow([])

            writer.writerow(["=== SECURITY POSTURE SCORE TREND HISTORY ==="])
            writer.writerow(["Timestamp", "Security Score (0-100)", "Active Real Alerts"])
            for h_pt in payload["security_posture"].get("history", []):
                writer.writerow([h_pt.get("timestamp", ""), h_pt.get("score", 100), h_pt.get("real_alerts", 0)])
            writer.writerow([])

            writer.writerow(["=== DEVICE BANDWIDTH & RISK INTELLIGENCE ==="])
            writer.writerow(
                ["MAC Address", "Device Name", "Type", "IP Address", "Risk Level", "Packets", "Upload MB", "Download MB", "Local MB", "Total MB", "Last Seen"]
            )
            for mac, dev in payload["bandwidth"].items():
                r_info = payload["device_risks"].get(mac.lower(), {})
                writer.writerow([
                    mac,
                    dev.get("name", ""),
                    dev.get("type", ""),
                    dev.get("ip", ""),
                    r_info.get("summary", "LOW (0)"),
                    dev.get("packets", 0),
                    dev.get("upload_mb", 0.0),
                    dev.get("download_mb", 0.0),
                    dev.get("local_mb", 0.0),
                    dev.get("total_mb", 0.0),
                    dev.get("last_seen", ""),
                ])
            writer.writerow([])

            writer.writerow(["=== SECURITY, THREAT INTEL & ANOMALY ALERTS ==="])
            writer.writerow(
                ["ID", "Timestamp", "Status", "Origin", "Alert Type", "Severity", "Source IP", "Destination IP", "Confidence", "Details", "Analyst Notes"]
            )
            for alert in payload["security_alerts"]:
                details = alert.get("details") or (f"Ports: {alert.get('ports')}" if "ports" in alert else "")
                writer.writerow([
                    alert.get("id", ""),
                    alert.get("timestamp", ""),
                    alert.get("status", "OPEN"),
                    "SIMULATED" if alert.get("is_simulated") else "REAL",
                    alert.get("alert_type", ""),
                    alert.get("severity", ""),
                    alert.get("src_ip", ""),
                    alert.get("dst_ip", ""),
                    alert.get("confidence", ""),
                    details,
                    alert.get("analyst_notes", ""),
                ])

        return filepath

    def _build_html_document(self, payload: Dict[str, Any], for_pdf: bool = False) -> str:
        summary = payload["summary"]
        sev = summary["severity_breakdown"]
        posture = payload["security_posture"]

        bw_rows = ""
        for mac, dev in payload["bandwidth"].items():
            r_info = payload["device_risks"].get(mac.lower(), {"summary": "LOW (0)"})
            bw_rows += (
                f"<tr>"
                f"<td><code>{html.escape(str(mac))}</code></td>"
                f"<td>{html.escape(str(dev.get('name', '')))}</td>"
                f"<td>{html.escape(str(dev.get('type', '')))}</td>"
                f"<td><code>{html.escape(str(dev.get('ip', '')))}</code></td>"
                f"<td>{html.escape(str(r_info.get('summary', 'LOW (0)')))}</td>"
                f"<td>{dev.get('packets', 0):,}</td>"
                f"<td>{dev.get('upload_mb', 0):.4f} MB</td>"
                f"<td>{dev.get('download_mb', 0):.4f} MB</td>"
                f"<td><strong>{dev.get('total_mb', 0):.4f} MB</strong></td>"
                f"</tr>"
            )
        if not bw_rows:
            bw_rows = "<tr><td colspan='9' style='text-align:center;color:#9CA3AF;'>No bandwidth records captured yet.</td></tr>"

        factor_rows = ""
        for f in posture.get("factors", []):
            factor_rows += (
                f"<tr>"
                f"<td><strong>{html.escape(str(f.get('name', '')))}</strong></td>"
                f"<td>{f.get('deduction', 0)} pts</td>"
                f"<td>{html.escape(str(f.get('detail', '')))}</td>"
                f"</tr>"
            )

        trend_pts = " &rarr; ".join(
            f"{h.get('score', 100)} ({str(h.get('timestamp', ''))[11:16]})"
            for h in posture.get("history", [])[-8:]
        ) or f"{summary['security_score']}"

        alert_rows = ""
        for alert in reversed(payload["security_alerts"][-50:]):
            s_level = str(alert.get("severity", "LOW")).upper()
            badge_cls = "badge-low"
            if s_level == "CRITICAL":
                badge_cls = "badge-critical"
            elif s_level == "HIGH":
                badge_cls = "badge-high"
            elif s_level == "MEDIUM":
                badge_cls = "badge-medium"

            details = alert.get("details") or ""
            notes = alert.get("analyst_notes")
            if notes:
                details += f" [Analyst Note: {notes}]"
            st = str(alert.get("status", "OPEN")).upper()
            alert_rows += (
                f"<tr>"
                f"<td>{html.escape(str(alert.get('timestamp', ''))[:19])}</td>"
                f"<td><code>{html.escape(st)}</code></td>"
                f"<td><strong>{html.escape(str(alert.get('alert_type', '')))}</strong></td>"
                f"<td><span class='badge {badge_cls}'>{html.escape(s_level)}</span></td>"
                f"<td><code>{html.escape(str(alert.get('src_ip', '')))}</code></td>"
                f"<td><code>{html.escape(str(alert.get('dst_ip', '')))}</code></td>"
                f"<td>{html.escape(str(details))}</td>"
                f"</tr>"
            )
        if not alert_rows:
            alert_rows = "<tr><td colspan='7' style='text-align:center;color:#9CA3AF;'>No security alerts recorded in selected window.</td></tr>"

        bg_body = "#FFFFFF" if for_pdf else "#121316"
        fg_body = "#111827" if for_pdf else "#F3F4F6"
        bg_card = "#F9FAFB" if for_pdf else "#1A1C20"
        border_col = "#D1D5DB" if for_pdf else "#2A2D34"
        accent_col = "#059669" if for_pdf else "#10B981"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Home-NIDS v3.1 Security &amp; Network Forensics Report</title>
<style>
  body {{ background:{bg_body}; color:{fg_body}; font-family:'Segoe UI',system-ui,sans-serif; margin:0; padding:28px; }}
  .container {{ max-width:1200px; margin:0 auto; }}
  .header {{ border-bottom:1px solid {border_col}; padding-bottom:16px; margin-bottom:22px; }}
  h1 {{ margin:0; color:{accent_col}; font-size:24px; }}
  h2 {{ color:{fg_body}; font-size:16px; margin-top:26px; border-left:4px solid {accent_col}; padding-left:10px; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(175px, 1fr)); gap:12px; }}
  .card {{ background:{bg_card}; border:1px solid {border_col}; border-radius:6px; padding:14px; }}
  .card .label {{ color:#6B7280; font-size:11px; text-transform:uppercase; font-weight:600; }}
  .card .val {{ font-size:22px; font-weight:700; margin-top:4px; }}
  table {{ width:100%; border-collapse:collapse; background:{bg_card}; border:1px solid {border_col}; border-radius:6px; margin-top:10px; }}
  th, td {{ padding:9px 12px; text-align:left; border-bottom:1px solid {border_col}; font-size:12px; }}
  th {{ color:#6B7280; font-weight:600; text-transform:uppercase; font-size:11px; }}
  code {{ color:{accent_col}; font-family:Consolas,monospace; }}
  .badge {{ padding:2px 7px; border-radius:4px; font-size:11px; font-weight:700; }}
  .badge-critical {{ background:#7f1d1d; color:#fecaca; }}
  .badge-high {{ background:#7c2d12; color:#fed7aa; }}
  .badge-medium {{ background:#713f12; color:#fef08a; }}
  .badge-low {{ background:#14532d; color:#bbf7d0; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>Home-NIDS v3.1 — Security Posture &amp; Network Forensics Report</h1>
    <div style="color:#6B7280;font-size:12px;margin-top:4px;">
      Period: <strong>{html.escape(payload['report_period'])}</strong> &bull;
      Generated: <strong>{html.escape(payload['generated_at'])}</strong> &bull;
      Audit Chain: <strong>{'VERIFIED (SHA-256)' if summary['audit_chain_verified'] else 'TAMPERED'} ({summary['audit_entries_checked']} entries)</strong>
    </div>
  </div>

  <div class="cards">
    <div class="card"><div class="label">Security Score</div><div class="val">{summary['security_score']} / 100 ({html.escape(summary['security_grade'])})</div></div>
    <div class="card"><div class="label">Real Threats</div><div class="val">{summary['real_alerts']} ({sev.get('CRITICAL',0)} Crit / {sev.get('HIGH',0)} High)</div></div>
    <div class="card"><div class="label">Packets Analyzed</div><div class="val">{summary['packets_captured']:,}</div></div>
    <div class="card"><div class="label">Total Traffic</div><div class="val">{summary['total_mb']:.2f} MB</div></div>
    <div class="card"><div class="label">LAN Endpoints</div><div class="val">{summary['discovered_lan_devices']} Discovered / {summary['registered_devices']} Reg</div></div>
    <div class="card"><div class="label">Suppressed FP Rules</div><div class="val">{summary['suppressed_false_positive_rules']}</div></div>
  </div>

  <h2>Security Posture Factors &amp; Historical Trend</h2>
  <div style="font-size:12px;margin-bottom:8px;">
    <strong>Completeness:</strong> {html.escape(summary['telemetry_completeness'])} &nbsp;|&nbsp;
    <strong>Score Trend:</strong> {trend_pts}
  </div>
  <table>
    <thead><tr><th>Factor</th><th>Impact</th><th>Measured Evidence</th></tr></thead>
    <tbody>{factor_rows}</tbody>
  </table>

  <h2>Device Bandwidth &amp; Endpoint Risk Intelligence</h2>
  <table>
    <thead>
      <tr><th>MAC</th><th>Device Name</th><th>Type</th><th>IP</th><th>Risk Score</th><th>Packets</th><th>Upload</th><th>Download</th><th>Total</th></tr>
    </thead>
    <tbody>{bw_rows}</tbody>
  </table>

  <h2>Security, Threat Intel &amp; Anomaly Alerts (With Case Status &amp; Notes)</h2>
  <table>
    <thead>
      <tr><th>Timestamp</th><th>Status</th><th>Alert Type</th><th>Severity</th><th>Source IP</th><th>Dest IP</th><th>Details &amp; Notes</th></tr>
    </thead>
    <tbody>{alert_rows}</tbody>
  </table>
</div>
</body>
</html>"""

    def export_html(self, filepath: Optional[str] = None, period: str = "all") -> str:
        """Export a self-contained charcoal-themed HTML dashboard report under reports/<YYYY-MM-DD>/html/."""
        payload = self.collect_report_payload(period=period)
        if not filepath:
            filepath = self._build_default_filepath("html", period=period)

        html_doc = self._build_html_document(payload, for_pdf=False)
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_doc)
        return filepath

    def export_pdf(self, filepath: Optional[str] = None, period: str = "all") -> str:
        """Export a native PDF compliance and forensics report under reports/<YYYY-MM-DD>/pdf/."""
        payload = self.collect_report_payload(period=period)
        if not filepath:
            filepath = self._build_default_filepath("pdf", period=period)

        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        html_doc = self._build_html_document(payload, for_pdf=True)

        try:
            from PySide6.QtGui import QGuiApplication, QPageSize, QPdfWriter, QTextDocument
            app = QGuiApplication.instance()
            created_app = False
            if app is None:
                app = QGuiApplication(sys.argv)
                created_app = True

            writer = QPdfWriter(filepath)
            writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
            writer.setTitle("Home-NIDS v3.1 Security & Network Forensics Report")
            writer.setCreator("Home-NIDS v3.1")

            doc = QTextDocument()
            doc.setHtml(html_doc)
            doc.print_(writer)

            if created_app:
                app.quit()

            if os.path.exists(filepath) and os.path.getsize(filepath) > 100:
                return filepath
        except Exception:
            pass

        # Minimal valid PDF-1.4 fallback if headless Qt PDF rendering is unavailable
        summary_line = (
            f"Home-NIDS v3.1 Report ({payload['generated_at']}) - "
            f"Score: {payload['summary']['security_score']}/100 - "
            f"Real Alerts: {payload['summary']['real_alerts']}"
        )
        pdf_bytes = (
            b"%PDF-1.4\n"
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n"
            b"4 0 obj << /Length " + str(len(summary_line) + 30).encode("ascii") + b" >>\nstream\n"
            b"BT /F1 12 Tf 40 740 Td (" + summary_line.encode("ascii", errors="ignore") + b") Tj ET\n"
            b"endstream\nendobj\n"
            b"xref\n0 5\n0000000000 65535 f \n"
            b"trailer << /Size 5 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n"
        )
        with open(filepath, "wb") as f:
            f.write(pdf_bytes)
        return filepath
