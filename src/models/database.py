"""
Home-NIDS v2.9 - SQLite Historical Database & Migration Engine (Phase 3.1)
==========================================================================
Provides thread-safe, WAL-enabled SQLite storage for growing historical data:
- security_alerts (with 5-second burst deduplication and indexed pagination)
- dns_queries
- protocol_events
- device_history
- audit_logs
- notifications
- analytics_history (long-term traffic & posture snapshots)

Includes idempotent JSON-to-SQLite migration, pre-migration JSON backup
(without deleting original JSON files), record-count & integrity verification,
and a full rollback utility.
"""

import hashlib
import json
import os
import re
import shutil
import sqlite3
import threading
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple


_CREDENTIAL_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd|secret|token|api_key)\s*[:=]\s*(['\"]?)[^\s,'\";}]+\2"),
    re.compile(r'(?i)"(password|passwd|pwd|secret|token|api_key)"\s*:\s*"[^"]*"'),
]


def _sanitize_audit_text(text: str) -> str:
    """Ensure passwords, tokens, or router credentials are never stored in audit logs."""
    out = str(text or "")
    for pat in _CREDENTIAL_PATTERNS:
        out = pat.sub(r"\1=[REDACTED]", out)
    return out


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
LOGS_DIR = os.path.join(PROJECT_ROOT, "logs")
DB_PATH = os.path.join(DATA_DIR, "home_nids.db")
JSON_BACKUP_DIR = os.path.join(DATA_DIR, "json_backup_before_sqlite")

SCHEMA_VERSION = 2


def _compute_hash(*parts: Any) -> str:
    raw = "|".join(str(p or "") for p in parts)
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()


class HomeNIDSDatabase:
    """Thread-safe SQLite storage manager with WAL concurrency and JSON migration."""

    def __init__(self, db_path: Optional[str] = None, auto_migrate: bool = True):
        self.db_path = db_path or DB_PATH
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._lock = threading.RLock()
        self._local = threading.local()
        self.change_version = 0
        self._cached_counts: Optional[Dict[str, int]] = None
        self._cached_unread: Optional[int] = None
        self._init_schema()
        if auto_migrate and self.db_path == DB_PATH:
            self.migrate_json_to_sqlite()

    def _connect(self) -> sqlite3.Connection:
        """Reuse a persistent thread-local SQLite WAL connection to avoid per-call connection & PRAGMA overhead."""
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.execute("SELECT 1")
                return conn
            except Exception:
                self._local.conn = None
        conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        # WAL mode lets the UI read while the capture thread writes without locking errors
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA cache_size=-8000;")
        self._local.conn = conn
        return conn

    def _close_conn(self, _conn: sqlite3.Connection):
        """Keep thread-local pooled connection open and invalidate summary cache if needed."""
        pass

    def get_dashboard_fast_summary(self) -> Dict[str, Any]:
        """
        Sub-millisecond cached summary for the 1s GUI refresh loop.
        Only queries SQLite when `change_version` has changed.
        """
        with self._lock:
            if getattr(self, "_fast_summary_cache", None) is not None and getattr(self, "_fast_summary_ver", -1) == self.change_version:
                return self._fast_summary_cache

            conn = self._connect()
            sev_rows = conn.execute(
                """
                SELECT severity, is_simulated, COUNT(*) AS cnt
                FROM security_alerts
                WHERE UPPER(COALESCE(status, 'OPEN')) NOT IN ('FALSE_POSITIVE', 'RESOLVED')
                GROUP BY severity, is_simulated
                """
            ).fetchall()
            sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "SIMULATED": 0}
            real_total = 0
            for r in sev_rows:
                cnt = int(r["cnt"])
                if r["is_simulated"]:
                    sev_counts["SIMULATED"] += cnt
                else:
                    real_total += cnt
                    s = str(r["severity"]).upper()
                    if s in sev_counts:
                        sev_counts[s] += cnt

            dns_cnt = int(conn.execute("SELECT COUNT(*) FROM dns_queries").fetchone()[0])
            unread_cnt = int(conn.execute("SELECT COUNT(*) FROM notifications WHERE is_read = 0").fetchone()[0])
            recent_rows = conn.execute(
                """
                SELECT * FROM (
                    SELECT * FROM security_alerts ORDER BY id DESC LIMIT 20
                ) ORDER BY id ASC
                """
            ).fetchall()
            recent_alerts = [self._row_to_alert(r) for r in recent_rows]

            summary = {
                "version": self.change_version,
                "sev_counts": sev_counts,
                "real_alert_count": real_total,
                "total_alert_count": real_total + sev_counts["SIMULATED"],
                "dns_count": dns_cnt,
                "unread_notifications": unread_cnt,
                "recent_alerts": recent_alerts,
            }
            self._fast_summary_cache = summary
            self._fast_summary_ver = self.change_version
            return summary

    def _mark_dirty(self):
        self.change_version += 1
        self._cached_counts = None
        self._cached_unread = None

    def _init_schema(self):
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.executescript(
                        """
                        CREATE TABLE IF NOT EXISTS schema_version (
                            version INTEGER PRIMARY KEY,
                            applied_at TEXT NOT NULL,
                            description TEXT NOT NULL
                        );

                        CREATE TABLE IF NOT EXISTS security_alerts (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            record_hash TEXT UNIQUE,
                            timestamp TEXT NOT NULL,
                            last_seen TEXT NOT NULL,
                            alert_type TEXT NOT NULL,
                            severity TEXT NOT NULL,
                            classification TEXT NOT NULL,
                            is_simulated INTEGER NOT NULL DEFAULT 0,
                            protocol TEXT NOT NULL DEFAULT 'IP',
                            src_ip TEXT NOT NULL DEFAULT '',
                            dst_ip TEXT NOT NULL DEFAULT '',
                            confidence REAL,
                            hit_count INTEGER NOT NULL DEFAULT 1,
                            source_module TEXT NOT NULL DEFAULT 'NIDS Engine',
                            details TEXT NOT NULL DEFAULT '',
                            extra_json TEXT NOT NULL DEFAULT '{}'
                        );

                        CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON security_alerts(timestamp);
                        CREATE INDEX IF NOT EXISTS idx_alerts_severity ON security_alerts(severity);
                        CREATE INDEX IF NOT EXISTS idx_alerts_type ON security_alerts(alert_type);
                        CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON security_alerts(src_ip);
                        CREATE INDEX IF NOT EXISTS idx_alerts_dst_ip ON security_alerts(dst_ip);
                        CREATE INDEX IF NOT EXISTS idx_alerts_simulated ON security_alerts(is_simulated);
                        CREATE INDEX IF NOT EXISTS idx_alerts_class ON security_alerts(classification);

                        CREATE TABLE IF NOT EXISTS dns_queries (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            record_hash TEXT UNIQUE,
                            timestamp TEXT NOT NULL,
                            device TEXT NOT NULL DEFAULT 'Unknown Device',
                            device_type TEXT NOT NULL DEFAULT 'Unknown',
                            mac TEXT NOT NULL DEFAULT '',
                            src_ip TEXT NOT NULL DEFAULT '',
                            domain TEXT NOT NULL DEFAULT '',
                            dns_server TEXT NOT NULL DEFAULT '',
                            query_type TEXT NOT NULL DEFAULT 'A',
                            protocol TEXT NOT NULL DEFAULT 'UDP',
                            port INTEGER NOT NULL DEFAULT 53
                        );

                        CREATE INDEX IF NOT EXISTS idx_dns_timestamp ON dns_queries(timestamp);
                        CREATE INDEX IF NOT EXISTS idx_dns_src_ip ON dns_queries(src_ip);
                        CREATE INDEX IF NOT EXISTS idx_dns_domain ON dns_queries(domain);

                        CREATE TABLE IF NOT EXISTS protocol_events (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            record_hash TEXT UNIQUE,
                            timestamp TEXT NOT NULL,
                            proto_type TEXT NOT NULL,
                            src_ip TEXT NOT NULL DEFAULT '',
                            dst_ip TEXT NOT NULL DEFAULT '',
                            port INTEGER NOT NULL DEFAULT 0,
                            payload_json TEXT NOT NULL DEFAULT '{}'
                        );

                        CREATE INDEX IF NOT EXISTS idx_proto_timestamp ON protocol_events(timestamp);
                        CREATE INDEX IF NOT EXISTS idx_proto_type ON protocol_events(proto_type);
                        CREATE INDEX IF NOT EXISTS idx_proto_src_ip ON protocol_events(src_ip);

                        CREATE TABLE IF NOT EXISTS device_history (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            record_hash TEXT UNIQUE,
                            timestamp TEXT NOT NULL,
                            event_type TEXT NOT NULL,
                            mac TEXT NOT NULL DEFAULT '',
                            ip TEXT NOT NULL DEFAULT '',
                            hostname TEXT NOT NULL DEFAULT '-',
                            vendor TEXT NOT NULL DEFAULT 'Unknown',
                            details TEXT NOT NULL DEFAULT ''
                        );

                        CREATE INDEX IF NOT EXISTS idx_devhist_timestamp ON device_history(timestamp);
                        CREATE INDEX IF NOT EXISTS idx_devhist_mac ON device_history(mac);
                        CREATE INDEX IF NOT EXISTS idx_devhist_event ON device_history(event_type);

                        CREATE TABLE IF NOT EXISTS audit_logs (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp TEXT NOT NULL,
                            action_type TEXT NOT NULL,
                            target TEXT NOT NULL DEFAULT '',
                            result TEXT NOT NULL DEFAULT 'SUCCESS',
                            details TEXT NOT NULL DEFAULT ''
                        );

                        CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);
                        CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action_type);

                        CREATE TABLE IF NOT EXISTS notifications (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            dedup_key TEXT,
                            timestamp TEXT NOT NULL,
                            severity TEXT NOT NULL,
                            category TEXT NOT NULL,
                            title TEXT NOT NULL,
                            message TEXT NOT NULL,
                            target_ip TEXT NOT NULL DEFAULT '',
                            alert_id INTEGER,
                            is_read INTEGER NOT NULL DEFAULT 0
                        );

                        CREATE INDEX IF NOT EXISTS idx_notif_timestamp ON notifications(timestamp);
                        CREATE INDEX IF NOT EXISTS idx_notif_read ON notifications(is_read);

                        CREATE TABLE IF NOT EXISTS analytics_history (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp TEXT NOT NULL,
                            packets_captured INTEGER NOT NULL DEFAULT 0,
                            bytes_total INTEGER NOT NULL DEFAULT 0,
                            real_alerts INTEGER NOT NULL DEFAULT 0,
                            security_score INTEGER,
                            metrics_json TEXT NOT NULL DEFAULT '{}'
                        );

                        CREATE INDEX IF NOT EXISTS idx_analytics_timestamp ON analytics_history(timestamp);

                        CREATE TABLE IF NOT EXISTS suppressed_rules (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            created_at TEXT NOT NULL,
                            alert_type TEXT NOT NULL,
                            src_ip TEXT NOT NULL DEFAULT '*',
                            dst_ip TEXT NOT NULL DEFAULT '*',
                            reason TEXT NOT NULL DEFAULT 'Marked False Positive by Analyst'
                        );

                        CREATE INDEX IF NOT EXISTS idx_supp_type ON suppressed_rules(alert_type);

                        CREATE TABLE IF NOT EXISTS device_traffic_history (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp TEXT NOT NULL,
                            mac TEXT NOT NULL,
                            ip TEXT NOT NULL DEFAULT '',
                            name TEXT NOT NULL DEFAULT '',
                            packets INTEGER NOT NULL DEFAULT 0,
                            upload_bytes INTEGER NOT NULL DEFAULT 0,
                            download_bytes INTEGER NOT NULL DEFAULT 0,
                            local_bytes INTEGER NOT NULL DEFAULT 0,
                            total_bytes INTEGER NOT NULL DEFAULT 0
                        );

                        CREATE INDEX IF NOT EXISTS idx_devtraffic_ts ON device_traffic_history(timestamp);
                        CREATE INDEX IF NOT EXISTS idx_devtraffic_mac ON device_traffic_history(mac);
                        """
                    )
                    # Idempotent Schema v2 column migrations
                    alert_cols = {r["name"] for r in conn.execute("PRAGMA table_info(security_alerts)").fetchall()}
                    if "status" not in alert_cols:
                        conn.execute("ALTER TABLE security_alerts ADD COLUMN status TEXT NOT NULL DEFAULT 'OPEN'")
                    if "analyst_notes" not in alert_cols:
                        conn.execute("ALTER TABLE security_alerts ADD COLUMN analyst_notes TEXT NOT NULL DEFAULT ''")

                    audit_cols = {r["name"] for r in conn.execute("PRAGMA table_info(audit_logs)").fetchall()}
                    if "prev_hash" not in audit_cols:
                        conn.execute("ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT NOT NULL DEFAULT 'GENESIS'")
                    if "entry_hash" not in audit_cols:
                        conn.execute("ALTER TABLE audit_logs ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''")

                    # Backfill cryptographic SHA-256 hash chain for any unchained audit log rows
                    unchained = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE entry_hash = '' OR entry_hash IS NULL").fetchone()[0]
                    if unchained > 0:
                        all_audits = conn.execute("SELECT id, timestamp, action_type, target, result, details FROM audit_logs ORDER BY id ASC").fetchall()
                        prev_h = "GENESIS"
                        for a_row in all_audits:
                            e_h = _compute_hash(
                                "audit_chain",
                                prev_h,
                                a_row["timestamp"],
                                a_row["action_type"],
                                a_row["target"],
                                a_row["result"],
                                a_row["details"],
                            )
                            conn.execute(
                                "UPDATE audit_logs SET prev_hash = ?, entry_hash = ? WHERE id = ?",
                                (prev_h, e_h, a_row["id"]),
                            )
                            prev_h = e_h

                    cur = conn.execute(
                        "SELECT version FROM schema_version WHERE version = ?",
                        (SCHEMA_VERSION,),
                    )
                    if cur.fetchone() is None:
                        conn.execute(
                            "INSERT INTO schema_version (version, applied_at, description) VALUES (?, ?, ?)",
                            (
                                SCHEMA_VERSION,
                                datetime.now().isoformat(timespec="seconds"),
                                "Home-NIDS v3.1 Phase 2 schema: alert lifecycle status/notes, suppressed_rules, device_traffic_history, and SHA-256 hash-chained audit_logs",
                            ),
                        )
            finally:
                self._close_conn(conn)

    def get_schema_version(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
                return int(row["v"]) if row and row["v"] is not None else 0
            finally:
                self._close_conn(conn)

    # ------------------------------------------------------------------
    # JSON Backup, Migration, Integrity Verification & Rollback
    # ------------------------------------------------------------------
    @staticmethod
    def _json_sources() -> Dict[str, str]:
        return {
            "security": os.path.join(LOGS_DIR, "security.json"),
            "dns": os.path.join(DATA_DIR, "dns.json"),
            "protocols": os.path.join(DATA_DIR, "protocols.json"),
            "device_history": os.path.join(DATA_DIR, "device_history.json"),
        }

    def backup_original_json_files(self, backup_dir: Optional[str] = None) -> Dict[str, str]:
        """Copy original JSON files to backup directory without deleting originals."""
        target_dir = backup_dir or JSON_BACKUP_DIR
        os.makedirs(target_dir, exist_ok=True)
        backed_up: Dict[str, str] = {}
        for key, src_path in self._json_sources().items():
            if os.path.exists(src_path):
                dst_path = os.path.join(target_dir, os.path.basename(src_path))
                if not os.path.exists(dst_path):
                    shutil.copy2(src_path, dst_path)
                backed_up[key] = dst_path
        return backed_up

    @staticmethod
    def _safe_load_json_list(path: str) -> List[Dict[str, Any]]:
        if not os.path.exists(path):
            return []
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
        except Exception:
            return []

    def migrate_json_to_sqlite(self) -> Dict[str, Any]:
        """
        Idempotently import existing JSON historical files into SQLite.
        Preserves all original JSON files and prevents duplicate imports via record_hash.
        """
        self.backup_original_json_files()
        sources = self._json_sources()

        sec_list = self._safe_load_json_list(sources["security"])
        dns_list = self._safe_load_json_list(sources["dns"])
        proto_list = self._safe_load_json_list(sources["protocols"])
        hist_list = self._safe_load_json_list(sources["device_history"])

        inserted = {"security": 0, "dns": 0, "protocols": 0, "device_history": 0}

        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    # 1. Security Alerts
                    for idx, item in enumerate(sec_list):
                        if not isinstance(item, dict):
                            continue
                        ts = str(item.get("timestamp") or datetime.now().isoformat())
                        atype = str(item.get("alert_type", "UNKNOWN"))
                        sev = str(item.get("severity", "LOW")).upper()
                        is_sim = 1 if item.get("is_simulated") else 0
                        cls = "SIMULATED_EVENT" if is_sim else str(
                            item.get("classification")
                            or ("CONFIRMED_THREAT" if sev in ("CRITICAL", "HIGH") else "SUSPICIOUS_ACTIVITY")
                        ).upper()
                        proto = str(item.get("protocol", "IP")).upper()
                        src_ip = str(item.get("src_ip", ""))
                        dst_ip = str(item.get("dst_ip", ""))
                        details = str(item.get("details", atype))
                        r_hash = _compute_hash("alert", ts, atype, sev, is_sim, proto, src_ip, dst_ip, details, idx)

                        extra = {
                            k: v
                            for k, v in item.items()
                            if k
                            not in (
                                "timestamp", "last_seen", "alert_type", "severity",
                                "classification", "is_simulated", "protocol", "src_ip",
                                "dst_ip", "confidence", "hit_count", "source_module", "details",
                            )
                        }
                        cur = conn.execute(
                            """
                            INSERT OR IGNORE INTO security_alerts (
                                record_hash, timestamp, last_seen, alert_type, severity,
                                classification, is_simulated, protocol, src_ip, dst_ip,
                                confidence, hit_count, source_module, details, extra_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                r_hash,
                                ts,
                                str(item.get("last_seen", ts)),
                                atype,
                                sev,
                                cls,
                                is_sim,
                                proto,
                                src_ip,
                                dst_ip,
                                item.get("confidence"),
                                int(item.get("hit_count", 1)),
                                str(item.get("source_module", "NIDS Engine")),
                                details,
                                json.dumps(extra, ensure_ascii=False),
                            ),
                        )
                        inserted["security"] += cur.rowcount

                    # 2. DNS Queries
                    for item in dns_list:
                        if not isinstance(item, dict):
                            continue
                        ts = str(item.get("timestamp") or datetime.now().isoformat(timespec="seconds"))
                        dev = str(item.get("device", "Unknown Device"))
                        dom = str(item.get("domain", ""))
                        srv = str(item.get("dns_server", ""))
                        r_hash = _compute_hash("dns", dev, dom, srv)
                        cur = conn.execute(
                            """
                            INSERT OR IGNORE INTO dns_queries (
                                record_hash, timestamp, device, device_type, mac,
                                src_ip, domain, dns_server, query_type, protocol, port
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                r_hash,
                                ts,
                                dev,
                                str(item.get("type", "Unknown")),
                                str(item.get("mac", "")),
                                str(item.get("ip", "")),
                                dom,
                                srv,
                                str(item.get("query_type", "A")),
                                str(item.get("protocol", "UDP")),
                                int(item.get("port", 53)),
                            ),
                        )
                        inserted["dns"] += cur.rowcount

                    # 3. Protocol Events
                    for idx, item in enumerate(proto_list):
                        if not isinstance(item, dict):
                            continue
                        ts = str(item.get("timestamp") or datetime.now().isoformat(timespec="seconds"))
                        ptype = str(item.get("type", "TCP"))
                        src_ip = str(item.get("source_ip", ""))
                        dst_ip = str(item.get("destination_ip", ""))
                        port = int(item.get("port", 0))
                        payload_str = json.dumps(item, ensure_ascii=False, sort_keys=True)
                        r_hash = _compute_hash("proto", ts, ptype, src_ip, dst_ip, port, payload_str, idx)
                        cur = conn.execute(
                            """
                            INSERT OR IGNORE INTO protocol_events (
                                record_hash, timestamp, proto_type, src_ip, dst_ip, port, payload_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (r_hash, ts, ptype, src_ip, dst_ip, port, payload_str),
                        )
                        inserted["protocols"] += cur.rowcount

                    # 4. Device History
                    for idx, item in enumerate(hist_list):
                        if not isinstance(item, dict):
                            continue
                        ts = str(item.get("timestamp") or datetime.now().isoformat(timespec="seconds"))
                        ev = str(item.get("event", "CONNECTED"))
                        mac = str(item.get("mac", ""))
                        ip = str(item.get("ip", ""))
                        details = str(item.get("details", ""))
                        r_hash = _compute_hash("devhist", ts, ev, mac, ip, details, idx)
                        cur = conn.execute(
                            """
                            INSERT OR IGNORE INTO device_history (
                                record_hash, timestamp, event_type, mac, ip, hostname, vendor, details
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                r_hash,
                                ts,
                                ev,
                                mac,
                                ip,
                                str(item.get("hostname", "-")),
                                str(item.get("vendor", "Unknown")),
                                details,
                            ),
                        )
                        inserted["device_history"] += cur.rowcount
            finally:
                self._close_conn(conn)

        return {
            "json_counts": {
                "security": len(sec_list),
                "dns": len(dns_list),
                "protocols": len(proto_list),
                "device_history": len(hist_list),
            },
            "inserted": inserted,
            "db_counts": self.get_table_counts(),
        }

    def get_table_counts(self) -> Dict[str, int]:
        with self._lock:
            conn = self._connect()
            try:
                sec_cnt = conn.execute("SELECT COUNT(*) FROM security_alerts").fetchone()[0]
                dns_cnt = conn.execute("SELECT COUNT(*) FROM dns_queries").fetchone()[0]
                proto_cnt = conn.execute("SELECT COUNT(*) FROM protocol_events").fetchone()[0]
                hist_cnt = conn.execute("SELECT COUNT(*) FROM device_history").fetchone()[0]
                audit_cnt = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
                notif_cnt = conn.execute("SELECT COUNT(*) FROM notifications").fetchone()[0]
                anal_cnt = conn.execute("SELECT COUNT(*) FROM analytics_history").fetchone()[0]
                supp_cnt = conn.execute("SELECT COUNT(*) FROM suppressed_rules").fetchone()[0]
                dtr_cnt = conn.execute("SELECT COUNT(*) FROM device_traffic_history").fetchone()[0]
                return {
                    "security": sec_cnt,
                    "security_alerts": sec_cnt,
                    "dns": dns_cnt,
                    "dns_queries": dns_cnt,
                    "protocols": proto_cnt,
                    "protocol_events": proto_cnt,
                    "device_history": hist_cnt,
                    "audit_logs": audit_cnt,
                    "notifications": notif_cnt,
                    "analytics_history": anal_cnt,
                    "suppressed_rules": supp_cnt,
                    "device_traffic_history": dtr_cnt,
                }
            finally:
                self._close_conn(conn)

    def verify_audit_chain(self) -> Dict[str, Any]:
        """Verify the cryptographic SHA-256 hash chain across all rows in audit_logs."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT id, timestamp, action_type, target, result, details, prev_hash, entry_hash FROM audit_logs ORDER BY id ASC"
                ).fetchall()
            finally:
                self._close_conn(conn)

        expected_prev = "GENESIS"
        checked = 0
        for r in rows:
            checked += 1
            actual_prev = r["prev_hash"] or ""
            actual_hash = r["entry_hash"] or ""
            computed_hash = _compute_hash(
                "audit_chain",
                expected_prev,
                r["timestamp"],
                r["action_type"],
                r["target"],
                r["result"],
                r["details"],
            )
            if actual_prev != expected_prev or actual_hash != computed_hash:
                return {
                    "valid": False,
                    "checked_entries": checked,
                    "tampered_id": r["id"],
                    "head_hash": actual_hash,
                }
            expected_prev = computed_hash

        return {
            "valid": True,
            "checked_entries": checked,
            "tampered_id": None,
            "head_hash": expected_prev,
        }

    def verify_integrity(self) -> Dict[str, Any]:
        """Run PRAGMA integrity_check, verify SHA-256 audit log chain, and compare SQLite counts."""
        sources = self._json_sources()
        json_counts = {k: len(self._safe_load_json_list(p)) for k, p in sources.items()}
        with self._lock:
            conn = self._connect()
            try:
                pragma_res = conn.execute("PRAGMA integrity_check;").fetchone()[0]
            finally:
                self._close_conn(conn)
        db_counts = self.get_table_counts()
        counts_ok = all(db_counts[k] >= json_counts[k] for k in json_counts)
        audit_chain = self.verify_audit_chain()
        is_valid = (pragma_res == "ok" and counts_ok and audit_chain["valid"])
        schema_ver = self.get_schema_version()
        return {
            "db_path": self.db_path,
            "schema_version": schema_ver,
            "sqlite_integrity": pragma_res,
            "integrity_check": pragma_res,
            "is_valid": is_valid,
            "ok": is_valid,
            "audit_chain_valid": audit_chain["valid"],
            "audit_chain_checked": audit_chain["checked_entries"],
            "audit_head_hash": audit_chain["head_hash"],
            "json_counts": json_counts,
            "db_counts": db_counts,
            "table_counts": db_counts,
        }

    def rollback_to_json_backup(self, backup_dir: Optional[str] = None) -> Dict[str, Any]:
        """Restore original JSON files from backup_dir and rebuild SQLite tables from them."""
        src_dir = backup_dir or JSON_BACKUP_DIR
        restored = []
        for key, dst_path in self._json_sources().items():
            bak_file = os.path.join(src_dir, os.path.basename(dst_path))
            if os.path.exists(bak_file):
                os.makedirs(os.path.dirname(dst_path), exist_ok=True)
                shutil.copy2(bak_file, dst_path)
                restored.append(dst_path)

        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute("DELETE FROM security_alerts;")
                    conn.execute("DELETE FROM dns_queries;")
                    conn.execute("DELETE FROM protocol_events;")
                    conn.execute("DELETE FROM device_history;")
            finally:
                self._close_conn(conn)

        mig = self.migrate_json_to_sqlite()
        return {"ok": True, "restored_files": restored, "migration": mig}

    # ------------------------------------------------------------------
    # Security Alerts Operations
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> Dict[str, Any]:
        extra = {}
        try:
            extra = json.loads(row["extra_json"] or "{}")
        except Exception:
            extra = {}
        is_sim = bool(row["is_simulated"])
        alert = dict(extra)
        row_keys = row.keys()
        status_val = row["status"] if "status" in row_keys and row["status"] else "OPEN"
        notes_val = row["analyst_notes"] if "analyst_notes" in row_keys and row["analyst_notes"] else ""
        alert.update({
            "id": row["id"],
            "timestamp": row["timestamp"],
            "last_seen": row["last_seen"],
            "alert_type": row["alert_type"],
            "severity": row["severity"],
            "classification": row["classification"],
            "is_simulated": is_sim,
            "protocol": row["protocol"],
            "src_ip": row["src_ip"],
            "dst_ip": row["dst_ip"],
            "confidence": row["confidence"],
            "hit_count": row["hit_count"],
            "source_module": row["source_module"],
            "details": row["details"],
            "status": status_val,
            "analyst_notes": notes_val,
            "evidence": {
                "src_ip": row["src_ip"],
                "dst_ip": row["dst_ip"],
                "timestamp": row["timestamp"],
                "protocol": row["protocol"],
                "reason": row["details"],
                "source_module": row["source_module"],
                "is_simulated": is_sim,
            },
        })
        return alert

    def is_rule_suppressed(self, alert_type: str, src_ip: str = "", dst_ip: str = "") -> bool:
        """Check whether an alert signature matches an active False-Positive suppression rule."""
        atype = str(alert_type or "").upper()
        s_ip = str(src_ip or "")
        d_ip = str(dst_ip or "")
        with self._lock:
            conn = self._connect()
            row = conn.execute(
                """
                SELECT id FROM suppressed_rules
                WHERE UPPER(alert_type) = ?
                  AND (src_ip = '*' OR src_ip = '' OR src_ip = ?)
                  AND (dst_ip = '*' OR dst_ip = '' OR dst_ip = ?)
                LIMIT 1
                """,
                (atype, s_ip, d_ip),
            ).fetchone()
            return row is not None

    def add_suppressed_rule(
        self,
        alert_type: str,
        src_ip: str = "*",
        dst_ip: str = "*",
        reason: str = "Marked False Positive by Analyst",
    ) -> int:
        ts = datetime.now().isoformat(timespec="seconds")
        atype = str(alert_type or "UNKNOWN").upper()
        s_ip = str(src_ip or "*").strip() or "*"
        d_ip = str(dst_ip or "*").strip() or "*"
        with self._lock:
            conn = self._connect()
            with conn:
                cur = conn.execute(
                    """
                    INSERT INTO suppressed_rules (created_at, alert_type, src_ip, dst_ip, reason)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (ts, atype, s_ip, d_ip, reason),
                )
                rule_id = int(cur.lastrowid)
                # Also mark existing matching alerts as FALSE_POSITIVE
                if s_ip != "*":
                    conn.execute(
                        "UPDATE security_alerts SET status = 'FALSE_POSITIVE' WHERE UPPER(alert_type) = ? AND src_ip = ?",
                        (atype, s_ip),
                    )
                self._mark_dirty()
                return rule_id

    def remove_suppressed_rule(self, rule_id: int) -> bool:
        with self._lock:
            conn = self._connect()
            with conn:
                cur = conn.execute("DELETE FROM suppressed_rules WHERE id = ?", (int(rule_id),))
                self._mark_dirty()
                return cur.rowcount > 0

    def query_suppressed_rules(self) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            rows = conn.execute("SELECT * FROM suppressed_rules ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def update_alert_status_and_notes(
        self,
        alert_id: int,
        status: str = "OPEN",
        analyst_notes: str = "",
    ) -> bool:
        st = str(status or "OPEN").upper()
        if st not in ("OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"):
            st = "OPEN"
        safe_notes = _sanitize_audit_text(analyst_notes)
        with self._lock:
            conn = self._connect()
            with conn:
                cur = conn.execute(
                    "UPDATE security_alerts SET status = ?, analyst_notes = ? WHERE id = ?",
                    (st, safe_notes, int(alert_id)),
                )
                self._mark_dirty()
                return cur.rowcount > 0

    def insert_security_alert(self, event: Dict[str, Any]):
        ts = str(event.get("timestamp") or datetime.now().isoformat())
        atype = str(event.get("alert_type", "UNKNOWN"))
        sev = str(event.get("severity", "LOW")).upper()
        is_sim = 1 if event.get("is_simulated") else 0
        cls = str(event.get("classification", "SIMULATED_EVENT" if is_sim else "CONFIRMED_THREAT")).upper()
        proto = str(event.get("protocol", "IP")).upper()
        src_ip = str(event.get("src_ip", ""))
        dst_ip = str(event.get("dst_ip", ""))
        details = str(event.get("details", atype))
        module = str(event.get("source_module", "NIDS Engine"))
        conf = event.get("confidence")

        extra = {
            k: v
            for k, v in event.items()
            if k
            not in (
                "id", "timestamp", "last_seen", "alert_type", "severity",
                "classification", "is_simulated", "protocol", "src_ip",
                "dst_ip", "confidence", "hit_count", "source_module", "details", "evidence",
            )
        }

        with self._lock:
            if self.is_rule_suppressed(atype, src_ip, dst_ip):
                return False, -1
            conn = self._connect()
            try:
                with conn:
                    # 5-second burst deduplication against most recent matching alert
                    prev = conn.execute(
                        """
                        SELECT id, timestamp, hit_count FROM security_alerts
                        WHERE alert_type = ? AND src_ip = ? AND dst_ip = ?
                          AND protocol = ? AND is_simulated = ?
                        ORDER BY id DESC LIMIT 1
                        """,
                        (atype, src_ip, dst_ip, proto, is_sim),
                    ).fetchone()

                    if prev is not None:
                        try:
                            dt = abs(
                                datetime.fromisoformat(ts).timestamp()
                                - datetime.fromisoformat(prev["timestamp"]).timestamp()
                            )
                            if dt <= 5.0:
                                conn.execute(
                                    "UPDATE security_alerts SET hit_count = ?, last_seen = ? WHERE id = ?",
                                    (int(prev["hit_count"]) + 1, ts, prev["id"]),
                                )
                                self._mark_dirty()
                                return False, int(prev["id"])
                        except Exception:
                            pass

                    cur = conn.execute(
                        """
                        INSERT INTO security_alerts (
                            record_hash, timestamp, last_seen, alert_type, severity,
                            classification, is_simulated, protocol, src_ip, dst_ip,
                            confidence, hit_count, source_module, details, extra_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            None,
                            ts,
                            ts,
                            atype,
                            sev,
                            cls,
                            is_sim,
                            proto,
                            src_ip,
                            dst_ip,
                            conf,
                            int(event.get("hit_count", 1)),
                            module,
                            details,
                            json.dumps(extra, ensure_ascii=False),
                        ),
                    )
                    self._mark_dirty()
                    return True, cur.lastrowid
            finally:
                self._close_conn(conn)

    def query_alerts(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                if limit is not None and limit > 0:
                    rows = conn.execute(
                        """
                        SELECT * FROM (
                            SELECT * FROM security_alerts ORDER BY id DESC LIMIT ?
                        ) ORDER BY id ASC
                        """,
                        (int(limit),),
                    ).fetchall()
                else:
                    rows = conn.execute("SELECT * FROM security_alerts ORDER BY id ASC").fetchall()
                return [self._row_to_alert(r) for r in rows]
            finally:
                self._close_conn(conn)

    def query_alerts_paginated(
        self,
        page: int = 1,
        page_size: int = 50,
        severity: str = "ALL",
        classification: str = "ALL",
        search: str = "",
        origin: str = "ALL",
        status: str = "ALL",
        newest_first: bool = True,
    ) -> Dict[str, Any]:
        clauses: List[str] = []
        params: List[Any] = []

        sev = severity.upper()
        if sev != "ALL":
            clauses.append("UPPER(severity) = ?")
            params.append(sev)

        cls = classification.upper()
        if cls != "ALL":
            clauses.append("UPPER(classification) = ?")
            params.append(cls)

        orig = origin.upper()
        if orig == "REAL":
            clauses.append("is_simulated = 0")
        elif orig == "SIMULATED":
            clauses.append("is_simulated = 1")

        st = status.upper()
        if st != "ALL":
            clauses.append("UPPER(COALESCE(status, 'OPEN')) = ?")
            params.append(st)

        q = search.strip()
        if q:
            like = f"%{q}%"
            clauses.append(
                "(alert_type LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR protocol LIKE ? OR details LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        order_sql = "ORDER BY id DESC" if newest_first else "ORDER BY id ASC"

        with self._lock:
            conn = self._connect()
            try:
                total = conn.execute(
                    f"SELECT COUNT(*) FROM security_alerts {where_sql}",
                    params,
                ).fetchone()[0]

                page_size = max(1, int(page_size))
                total_pages = max(1, (total + page_size - 1) // page_size)
                page = max(1, min(int(page), total_pages))
                offset = (page - 1) * page_size

                rows = conn.execute(
                    f"SELECT * FROM security_alerts {where_sql} {order_sql} LIMIT ? OFFSET ?",
                    [*params, page_size, offset],
                ).fetchall()
                items = [self._row_to_alert(r) for r in rows]
            finally:
                self._close_conn(conn)

        return {
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
        }

    def clear_alerts(self):
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute("DELETE FROM security_alerts;")
                self._mark_dirty()
            finally:
                self._close_conn(conn)

    # ------------------------------------------------------------------
    # DNS, Protocol Events, Device History, Audit Log
    # ------------------------------------------------------------------
    def insert_dns_query(self, dns_record: Dict[str, Any]) -> bool:
        ts = str(dns_record.get("timestamp") or datetime.now().isoformat(timespec="seconds"))
        dev = str(dns_record.get("device", "Unknown Device"))
        dom = str(dns_record.get("domain", ""))
        srv = str(dns_record.get("dns_server", ""))
        r_hash = _compute_hash("dns", dev, dom, srv)
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO dns_queries (
                            record_hash, timestamp, device, device_type, mac,
                            src_ip, domain, dns_server, query_type, protocol, port
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            r_hash,
                            ts,
                            dev,
                            str(dns_record.get("type", "Unknown")),
                            str(dns_record.get("mac", "")),
                            str(dns_record.get("ip", "")),
                            dom,
                            srv,
                            str(dns_record.get("query_type", "A")),
                            str(dns_record.get("protocol", "UDP")),
                            int(dns_record.get("port", 53)),
                        ),
                    )
                    return cur.rowcount > 0
            finally:
                self._mark_dirty()
                self._close_conn(conn)

    def query_dns(self, limit: int = 1000) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT * FROM (
                        SELECT * FROM dns_queries ORDER BY id DESC LIMIT ?
                    ) ORDER BY id ASC
                    """,
                    (int(limit),),
                ).fetchall()
                return [
                    {
                        "timestamp": r["timestamp"],
                        "device": r["device"],
                        "type": r["device_type"],
                        "mac": r["mac"],
                        "ip": r["src_ip"],
                        "domain": r["domain"],
                        "dns_server": r["dns_server"],
                        "query_type": r["query_type"],
                        "protocol": r["protocol"],
                        "port": r["port"],
                    }
                    for r in rows
                ]
            finally:
                self._close_conn(conn)

    def insert_protocol_event(self, protocol_event: Dict[str, Any]):
        ts = str(protocol_event.get("timestamp") or datetime.now().isoformat(timespec="seconds"))
        ptype = str(protocol_event.get("type", "TCP"))
        src_ip = str(protocol_event.get("source_ip", ""))
        dst_ip = str(protocol_event.get("destination_ip", ""))
        port = int(protocol_event.get("port", 0))
        payload = dict(protocol_event)
        payload["timestamp"] = ts
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO protocol_events (
                            record_hash, timestamp, proto_type, src_ip, dst_ip, port, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (None, ts, ptype, src_ip, dst_ip, port, json.dumps(payload, ensure_ascii=False)),
                    )
            finally:
                self._close_conn(conn)

    def query_protocol_events(self, limit: int = 500) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT payload_json FROM (
                        SELECT id, payload_json FROM protocol_events ORDER BY id DESC LIMIT ?
                    ) ORDER BY id ASC
                    """,
                    (int(limit),),
                ).fetchall()
                out = []
                for r in rows:
                    try:
                        out.append(json.loads(r["payload_json"]))
                    except Exception:
                        pass
                return out
            finally:
                self._close_conn(conn)

    def insert_device_history(
        self,
        event_type: str,
        mac: str,
        ip: str,
        hostname: str,
        vendor: str,
        details: str,
        timestamp: Optional[str] = None,
    ):
        ts = timestamp or datetime.now().isoformat(timespec="seconds")
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO device_history (
                            record_hash, timestamp, event_type, mac, ip, hostname, vendor, details
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (None, ts, event_type, mac, ip, hostname, vendor, details),
                    )
            finally:
                self._close_conn(conn)

    def query_device_history(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                sql = "SELECT * FROM device_history ORDER BY id DESC"
                params: Tuple[Any, ...] = ()
                if limit > 0:
                    sql += " LIMIT ?"
                    params = (int(limit),)
                rows = conn.execute(sql, params).fetchall()
                return [
                    {
                        "timestamp": r["timestamp"],
                        "event": r["event_type"],
                        "mac": r["mac"],
                        "ip": r["ip"],
                        "hostname": r["hostname"],
                        "vendor": r["vendor"],
                        "details": r["details"],
                    }
                    for r in rows
                ]
            finally:
                self._close_conn(conn)

    def insert_device_traffic_snapshot(self, devices_dict: Dict[str, Dict[str, Any]]):
        """Record periodic per-device traffic volume snapshots into SQLite device_traffic_history."""
        if not isinstance(devices_dict, dict) or not devices_dict:
            return
        ts = datetime.now().isoformat(timespec="seconds")
        with self._lock:
            conn = self._connect()
            with conn:
                for mac, dev in devices_dict.items():
                    if not isinstance(dev, dict):
                        continue
                    conn.execute(
                        """
                        INSERT INTO device_traffic_history (
                            timestamp, mac, ip, name, packets, upload_bytes, download_bytes, local_bytes, total_bytes
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ts,
                            str(mac).lower(),
                            str(dev.get("ip", "")),
                            str(dev.get("name", "")),
                            int(dev.get("packets", 0)),
                            int(dev.get("upload_bytes", 0)),
                            int(dev.get("download_bytes", 0)),
                            int(dev.get("local_bytes", 0)),
                            int(dev.get("total_bytes", 0)),
                        ),
                    )

    def query_device_traffic_history(self, mac: Optional[str] = None, limit: int = 120) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            if mac:
                rows = conn.execute(
                    "SELECT * FROM device_traffic_history WHERE mac = ? ORDER BY id DESC LIMIT ?",
                    (mac.strip().lower(), int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM device_traffic_history ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
            return [dict(r) for r in rows]

    def insert_audit_log(self, action_type: str, target: str, result: str, details: str):
        ts = datetime.now().isoformat(timespec="seconds")
        act = str(action_type).upper()
        res_str = str(result).upper()
        safe_target = _sanitize_audit_text(target)
        safe_details = _sanitize_audit_text(details)
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    last_row = conn.execute(
                        "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                    prev_hash = (last_row["entry_hash"] if last_row and last_row["entry_hash"] else "GENESIS")
                    entry_hash = _compute_hash(
                        "audit_chain", prev_hash, ts, act, safe_target, res_str, safe_details
                    )
                    conn.execute(
                        """
                        INSERT INTO audit_logs (timestamp, action_type, target, result, details, prev_hash, entry_hash)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (ts, act, safe_target, res_str, safe_details, prev_hash, entry_hash),
                    )
            finally:
                self._close_conn(conn)

    def query_audit_logs(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                self._close_conn(conn)


_db_instance: Optional[HomeNIDSDatabase] = None
_db_init_lock = threading.Lock()


def get_db(auto_migrate: Optional[bool] = None) -> HomeNIDSDatabase:
    global _db_instance
    if _db_instance is None:
        with _db_init_lock:
            if _db_instance is None:
                if auto_migrate is None:
                    auto_migrate = os.environ.get("HOME_NIDS_DEFER_DB_MIGRATION", "0") != "1"
                _db_instance = HomeNIDSDatabase(auto_migrate=bool(auto_migrate))
    return _db_instance
