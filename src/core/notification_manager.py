"""
Home-NIDS v3.2 - Windows Desktop Toast & In-App Notification Manager
====================================================================
Manages:
1. In-App Notification persistence in SQLite (`notifications` table)
2. Native Windows 10/11 Desktop Toast delivery:
   - In Qt GUI mode: routes through the registered `QSystemTrayIcon.showMessage`
     handler on the Qt GUI thread (works reliably even when minimized).
   - In CLI/headless mode: uses PowerShell `System.Windows.Forms.NotifyIcon`
     with a valid system icon (and checks exit code), or `winotify` fallback.
3. Explicit `send_toast(..., force=True)` returning real delivery/blocked status
4. Strict deduplication, per-signature cooldowns, and rate limiting
"""

import base64
import os
import subprocess
import threading
import time
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.models.database import get_db
from src.models.storage import PROJECT_ROOT, _read_json


APP_CONFIG_FILE = os.path.join(PROJECT_ROOT, "config", "app_config.json")

SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


class NotificationManager:
    """Centralized In-App & Native Windows Toast Notification Service."""

    MAX_TOASTS_PER_WINDOW = 4
    RATE_WINDOW_SEC = 15.0
    _ui_toast_handler: Optional[Callable[[str, str, str], Tuple[bool, str]]] = None
    _ui_handler_lock = threading.Lock()

    def __init__(self):
        self._lock = threading.Lock()
        self._cooldown_map: Dict[str, float] = {}
        self._recent_toast_times: List[float] = []

    @classmethod
    def register_ui_toast_handler(cls, handler: Optional[Callable[[str, str, str], Tuple[bool, str]]]):
        """Register (or clear) a Qt GUI `QSystemTrayIcon.showMessage` dispatcher."""
        with cls._ui_handler_lock:
            cls._ui_toast_handler = handler

    @classmethod
    def has_ui_toast_handler(cls) -> bool:
        with cls._ui_handler_lock:
            return cls._ui_toast_handler is not None

    @staticmethod
    def get_preferences() -> Dict[str, Any]:
        defaults = {
            "toast_notifications_enabled": True,
            "min_toast_severity": "HIGH",
            "notification_cooldown_sec": 30,
            "notify_on_simulated": False,
        }
        data = _read_json(APP_CONFIG_FILE, {})
        if isinstance(data, dict):
            defaults.update(data)
        return defaults

    def should_notify_severity(self, severity: str, prefs: Optional[Dict[str, Any]] = None) -> bool:
        p = prefs or self.get_preferences()
        min_sev = str(p.get("min_toast_severity", "HIGH")).upper()
        sev = str(severity or "LOW").upper()
        return SEVERITY_RANK.get(sev, 1) >= SEVERITY_RANK.get(min_sev, 3)

    def _record_notification_db(
        self,
        dedup_key: str,
        sev: str,
        cat: str,
        title: str,
        message: str,
        target: str,
        alert_id: Optional[int],
    ) -> Optional[int]:
        ts_iso = datetime.now().isoformat(timespec="seconds")
        try:
            db = get_db()
            with db._lock:
                conn = db._connect()
                try:
                    with conn:
                        cur = conn.execute(
                            """
                            INSERT INTO notifications (
                                dedup_key, timestamp, severity, category, title, message, target_ip, alert_id, is_read
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                            """,
                            (dedup_key, ts_iso, sev, cat, title, message, target, alert_id),
                        )
                        return cur.lastrowid
                finally:
                    db._close_conn(conn)
        except Exception:
            return None

    def send_toast(
        self,
        title: str,
        message: str,
        severity: str = "HIGH",
        category: str = "SYSTEM_TEST",
        target_ip: str = "",
        alert_id: Optional[int] = None,
        force: bool = False,
        wait_for_delivery: bool = True,
        record_in_db: bool = True,
    ) -> Dict[str, Any]:
        """
        Dispatch a native Windows desktop toast notification (and optionally record in SQLite).
        When `force=True`, bypasses cooldowns, rate limits, and severity thresholds so
        operators can verify native Windows OS toast delivery at any time.
        """
        prefs = self.get_preferences()
        sev = str(severity or "HIGH").upper()
        cat = str(category or "SYSTEM_TEST").upper()
        target = str(target_ip or "")
        now = time.time()

        notif_id: Optional[int] = None
        if record_in_db:
            dedup_key = f"{cat}|{sev}|{target}|{title}|{int(now * 1000) if force else ''}"
            notif_id = self._record_notification_db(
                dedup_key=dedup_key,
                sev=sev,
                cat=cat,
                title=title,
                message=message,
                target=target,
                alert_id=alert_id,
            )

        toast_enabled = bool(prefs.get("toast_notifications_enabled", True))
        meets_sev = self.should_notify_severity(sev, prefs)
        # tests set HOME_NIDS_DISABLE_OS_TOAST=1 so they don't pop up real Windows notifications
        in_test_mode = os.environ.get("HOME_NIDS_DISABLE_OS_TOAST") == "1"

        if os.name != "nt":
            return {
                "recorded": notif_id is not None,
                "notification_id": notif_id,
                "toast_sent": False,
                "delivered": False,
                "reason": "Blocked: Native Windows Toast is only supported on Windows (os.name != 'nt')",
            }

        if in_test_mode:
            return {
                "recorded": notif_id is not None,
                "notification_id": notif_id,
                "toast_sent": False,
                "delivered": False,
                "reason": "Blocked: OS toast delivery suppressed by HOME_NIDS_DISABLE_OS_TOAST=1",
            }

        if not force:
            if not toast_enabled:
                return {
                    "recorded": notif_id is not None,
                    "notification_id": notif_id,
                    "toast_sent": False,
                    "delivered": False,
                    "reason": "Disabled: Native Windows Desktop Toasts disabled in app_config.json",
                }
            if not meets_sev:
                return {
                    "recorded": notif_id is not None,
                    "notification_id": notif_id,
                    "toast_sent": False,
                    "delivered": False,
                    "reason": f"Blocked: Severity {sev} below min_toast_severity ({prefs.get('min_toast_severity', 'HIGH')})",
                }
            with self._lock:
                self._recent_toast_times = [
                    t for t in self._recent_toast_times if (now - t) < self.RATE_WINDOW_SEC
                ]
                if len(self._recent_toast_times) >= self.MAX_TOASTS_PER_WINDOW:
                    return {
                        "recorded": notif_id is not None,
                        "notification_id": notif_id,
                        "toast_sent": False,
                        "delivered": False,
                        "reason": "Blocked: Toast rate limit reached",
                    }
                self._recent_toast_times.append(now)

        toast_title = f"Home-NIDS [{sev}] {cat}"
        toast_body = f"{title} — {message}" + (f" (Host: {target})" if target else "")

        # If Qt QSystemTrayIcon UI handler is active, route directly through it
        # (non-blocking, executes on Qt GUI thread via signal/slot).
        with self._ui_handler_lock:
            ui_handler = self._ui_toast_handler

        if ui_handler is not None:
            ok, detail = ui_handler(toast_title, toast_body, sev)
            if ok:
                note = detail + (
                    " (forced; policy toggle currently OFF)" if (force and not toast_enabled) else ""
                )
                return {
                    "recorded": notif_id is not None,
                    "notification_id": notif_id,
                    "toast_sent": True,
                    "delivered": True,
                    "reason": note,
                }
            # If UI tray failed (e.g. tray unavailable), fall through to headless OS fallback

        if wait_for_delivery:
            ok, detail = self._dispatch_windows_toast_sync(toast_title, toast_body, severity=sev)
            note = (
                detail + (" (forced; policy toggle currently OFF)" if (force and not toast_enabled) else "")
                if ok
                else f"Blocked/Failed: {detail}"
            )
            return {
                "recorded": notif_id is not None,
                "notification_id": notif_id,
                "toast_sent": ok,
                "delivered": ok,
                "reason": note,
            }

        threading.Thread(
            target=self._dispatch_windows_toast_sync,
            args=(toast_title, toast_body, sev),
            daemon=True,
        ).start()
        return {
            "recorded": notif_id is not None,
            "notification_id": notif_id,
            "toast_sent": True,
            "delivered": None,
            "reason": "Dispatched asynchronously to Windows desktop notification service",
        }

    def notify(
        self,
        severity: str,
        category: str,
        title: str,
        message: str,
        target_ip: str = "",
        alert_id: Optional[int] = None,
        is_simulated: bool = False,
        force_toast: bool = False,
    ) -> Dict[str, Any]:
        """
        Record an in-app notification in SQLite (with cooldown deduplication) and
        dispatch a native Windows desktop toast if severity/preferences permit.
        """
        prefs = self.get_preferences()
        sev = str(severity or "LOW").upper()
        cat = str(category or "THREAT_ALERT").upper()
        target = str(target_ip or "")

        if is_simulated and not prefs.get("notify_on_simulated", False) and not force_toast:
            return {"recorded": False, "toast_sent": False, "reason": "Simulated event excluded by policy"}

        if SEVERITY_RANK.get(sev, 1) < SEVERITY_RANK["MEDIUM"] and cat == "THREAT_ALERT" and not force_toast:
            return {"recorded": False, "toast_sent": False, "reason": "Below minimum notification severity"}

        cooldown_sec = max(5.0, float(prefs.get("notification_cooldown_sec", 30)))
        dedup_key = f"{cat}|{sev}|{target}|{title}"
        now = time.time()

        with self._lock:
            last_time = self._cooldown_map.get(dedup_key, 0.0)
            if not force_toast and (now - last_time) < cooldown_sec:
                return {"recorded": False, "toast_sent": False, "reason": "Suppressed by cooldown"}
            self._cooldown_map[dedup_key] = now

        notif_id = self._record_notification_db(
            dedup_key=dedup_key,
            sev=sev,
            cat=cat,
            title=title,
            message=message,
            target=target,
            alert_id=alert_id,
        )

        toast_res = self.send_toast(
            title=title,
            message=message,
            severity=sev,
            category=cat,
            target_ip=target,
            alert_id=alert_id,
            force=force_toast,
            wait_for_delivery=False,
            record_in_db=False,
        )
        return {
            "recorded": notif_id is not None,
            "notification_id": notif_id,
            "toast_sent": toast_res["toast_sent"],
            "reason": toast_res.get("reason", ""),
        }

    @classmethod
    def _dispatch_windows_toast_sync(
        cls,
        title: str,
        body: str,
        severity: str = "HIGH",
    ) -> Tuple[bool, str]:
        """
        Deliver a native Windows 10/11 desktop notification in CLI/headless mode.
        Uses PowerShell `System.Windows.Forms.NotifyIcon` with a valid system icon
        (backed by Win32 `Shell_NotifyIconW`, which visibly pops up in Windows
        Action Center without requiring a registered AppUserModelId).
        Returns `(succeeded, detail_message)`.
        """
        if os.name != "nt":
            return False, "Non-Windows OS"

        with cls._ui_handler_lock:
            ui_handler = cls._ui_toast_handler
        if ui_handler is not None:
            ok, detail = ui_handler(title, body, severity)
            if ok:
                return True, detail

        safe_title = title[:63].replace("'", "''").replace("\r", " ").replace("\n", " ")
        safe_body = body[:255].replace("'", "''").replace("\r", " ").replace("\n", " ")
        tooltip_icon = "Error" if str(severity).upper() == "CRITICAL" else "Warning"

        ps_script = "\n".join([
            "$ErrorActionPreference = 'Stop'",
            "$ProgressPreference = 'SilentlyContinue'",
            "Add-Type -AssemblyName System.Windows.Forms",
            "Add-Type -AssemblyName System.Drawing",
            "$n = New-Object System.Windows.Forms.NotifyIcon",
            f"$n.Icon = [System.Drawing.SystemIcons]::{tooltip_icon}",
            f"$n.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::{tooltip_icon}",
            f"$n.BalloonTipTitle = '{safe_title}'",
            f"$n.BalloonTipText = '{safe_body}'",
            "$n.Visible = $true",
            "$n.ShowBalloonTip(5000)",
            "Start-Sleep -Milliseconds 1200",
            "$n.Visible = $false",
            "$n.Dispose()",
        ])
        encoded_cmd = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")

        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-EncodedCommand", encoded_cmd],
                capture_output=True,
                text=True,
                timeout=8,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if proc.returncode == 0:
                return True, "Delivered via Windows Shell NotifyIcon Balloon"
            err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
            return False, f"Windows NotifyIcon error: {err[:180]}"
        except Exception as exc:
            return False, f"Windows Toast dispatch exception: {exc}"

    @classmethod
    def _dispatch_windows_toast_async(cls, title: str, body: str) -> bool:
        ok, _ = cls._dispatch_windows_toast_sync(title, body)
        return ok


_notif_manager: Optional[NotificationManager] = None
_notif_lock = threading.Lock()


def get_notification_manager() -> NotificationManager:
    global _notif_manager
    if _notif_manager is None:
        with _notif_lock:
            if _notif_manager is None:
                _notif_manager = NotificationManager()
    return _notif_manager
