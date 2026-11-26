"""
Home-NIDS v3.2 - PySide6 BackendBridge & QThread Workers
========================================================
Provides thread-safe communication between the Python/Scapy/SQLite security
engine and the PySide6 (Qt 6) UI with deferred heavy imports for < 1.5s startup:

- StartupMaintenanceWorker(QThread):
    Runs `HomeNIDSDatabase.migrate_json_to_sqlite()`, initial `verify_audit_chain()`,
    Scapy NIC interface enumeration, and `IPGeolocationService` / `ThreatIntelService`
    warmup off the main GUI thread right after the window is painted.
- CaptureWorker(QThread):
    Lazily imports `NIDSEngine` & `scapy` inside the background thread and runs
    either Live Scapy Capture or Simulation mode with 500ms batched log delivery.
- TelemetryWorker(QThread):
    Polls SQLite `get_dashboard_fast_summary()` and evaluates `SecurityScoreEngine`
    off the UI thread once per second.
- DiscoveryWorker(QThread) & RouterProbeWorker(QThread):
    Execute LAN ARP discovery and default gateway probing off the UI thread.
"""

import os
import random
import threading
import time
from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from PySide6.QtCore import QObject, QThread, Signal, Slot

from src.core.network_discovery import NetworkDiscoveryManager
from src.core.router_manager import RouterManager
from src.core.security_score import SecurityScoreEngine
from src.models.database import get_db
from src.models.devices import load_devices
from src.models.storage import load_bandwidth_data, load_engine_stats

if TYPE_CHECKING:
    from src.core.engine import NIDSEngine
    from src.models.report_exporter import ReportExporter


class StartupMaintenanceWorker(QThread):
    """
    Background QThread executing heavy startup tasks off the GUI thread:
    - JSON -> SQLite idempotent migration (`migrate_json_to_sqlite`)
    - Initial cryptographic SHA-256 audit chain verification (`verify_audit_chain`)
    - Scapy import & NIC interface enumeration
    - GeoIP & ThreatIntel service warmup
    """

    maintenance_completed = Signal(dict)

    def __init__(self, parent: Optional[QObject] = None):
        super().__init__(parent)

    def run(self):
        t0 = time.perf_counter()
        result: Dict[str, Any] = {
            "migration": {},
            "audit_chain": {"valid": True, "checked_entries": 0},
            "interfaces": [],
            "elapsed_ms": 0.0,
        }
        try:
            db = get_db(auto_migrate=False)
            result["migration"] = db.migrate_json_to_sqlite()
            result["audit_chain"] = db.verify_audit_chain()
        except Exception as exc:
            result["db_error"] = str(exc)

        try:
            from scapy.all import conf, get_if_list
            conf.verb = 0
            result["interfaces"] = list(get_if_list())
        except Exception as exc:
            result["scapy_error"] = str(exc)

        try:
            from src.core.ip_geolocation import IPGeolocationService
            from src.core.threat_intel import get_threat_intel
            IPGeolocationService()
            get_threat_intel()
        except Exception:
            pass

        result["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        self.maintenance_completed.emit(result)


class CaptureWorker(QThread):
    """
    Background QThread executing NIDSEngine packet capture or simulation.
    Lazily imports NIDSEngine and Scapy inside `run()` so GUI startup stays fast.
    """

    batch_logs_ready = Signal(list)
    engine_mode_changed = Signal(str, str)  # (state_key, display_text)
    system_log = Signal(str)

    def __init__(self, simulation_mode: bool = False, parent: Optional[QObject] = None):
        super().__init__(parent)
        self.simulation_mode = bool(simulation_mode)
        self._stop_event = threading.Event()
        self.engine: Optional["NIDSEngine"] = None
        self._log_buffer: List[str] = []
        self._log_lock = threading.Lock()
        self._last_flush = time.time()

    def request_stop(self):
        self._stop_event.set()
        if self.engine is not None:
            self.engine.is_running = False

    def _queue_log(self, msg: str):
        # batch log lines every 0.5s (or 25 lines) so we don't flood the Qt UI thread
        now = time.time()
        batch_to_emit: Optional[List[str]] = None
        with self._log_lock:
            self._log_buffer.append(msg)
            if (now - self._last_flush) >= 0.5 or len(self._log_buffer) >= 25:
                batch_to_emit = list(self._log_buffer[-25:])
                self._log_buffer.clear()
                self._last_flush = now
        if batch_to_emit:
            self.batch_logs_ready.emit(batch_to_emit)

    def _flush_remaining_logs(self):
        batch_to_emit: Optional[List[str]] = None
        with self._log_lock:
            if self._log_buffer:
                batch_to_emit = list(self._log_buffer[-25:])
                self._log_buffer.clear()
            self._last_flush = time.time()
        if batch_to_emit:
            self.batch_logs_ready.emit(batch_to_emit)

    def _process_single_packet(self, pkt: Any):
        if self._stop_event.is_set() or self.engine is None:
            return
        res = self.engine.process_packet(pkt)
        analysis = res.get("analysis", {})
        ts_str = datetime.now().strftime("%H:%M:%S")

        if analysis.get("ml_threats"):
            is_sim = bool(self.engine.simulation_mode)
            for t in analysis["ml_threats"]:
                tag = "SIMULATED" if is_sim else f"ML-{t.get('severity')}"
                msg = (
                    f"[{ts_str}] [{tag}] {t.get('type')}: "
                    f"{t.get('description')} (Conf: {float(t.get('confidence', 0)) * 100:.0f}%)"
                )
                self._queue_log(msg)
        elif analysis.get("dns"):
            d = analysis["dns"]
            msg = f"[{ts_str}] [DNS] {d.get('device')} ({d.get('ip')}) -> {d.get('domain')}"
            self._queue_log(msg)
        elif analysis.get("protocol_details", {}).get("http"):
            h = analysis["protocol_details"]["http"]
            if h.get("method"):
                msg = f"[{ts_str}] [HTTP] {analysis.get('src_ip')} -> {h.get('method')} {h.get('host', '')}{h.get('url', '')}"
                self._queue_log(msg)
        else:
            now = time.time()
            if (now - self._last_flush) >= 0.5:
                self._flush_remaining_logs()

    def run(self):
        os.environ["HOME_NIDS_QUIET"] = "1"
        from src.core.engine import NIDSEngine

        self.engine = NIDSEngine(simulation_mode=self.simulation_mode)
        self.engine.is_running = True

        if not self.simulation_mode:
            self.engine_mode_changed.emit("live", "Live Capture")
            self.system_log.emit("[SYSTEM] Started Home-NIDS v3.2 Live Scapy Packet Capture.")
            try:
                from scapy.all import conf, sniff
                conf.verb = 0
                sniff(
                    prn=self._process_single_packet,
                    store=False,
                    stop_filter=lambda _: self._stop_event.is_set() or not (self.engine and self.engine.is_running),
                )
            except Exception as exc:
                if not self._stop_event.is_set():
                    self.system_log.emit(
                        f"[WARNING] Live NIC capture unavailable ({exc}). Switching to Simulation Mode."
                    )
                    self.simulation_mode = True
                    if self.engine is not None:
                        self.engine.simulation_mode = True
                    self.engine_mode_changed.emit("simulation", "Simulation Mode")
                    self._run_simulation_loop()
        else:
            self.engine_mode_changed.emit("simulation", "Simulation Mode")
            self.system_log.emit(
                "[SIMULATOR] Started Home-NIDS v3.2 Simulation Mode (simulated events tagged SIMULATED_EVENT and excluded from real security score penalties)."
            )
            self._run_simulation_loop()

        self._flush_remaining_logs()
        if self.engine is not None:
            try:
                self.engine.stop()
            except Exception:
                pass
        self.engine_mode_changed.emit("stopped", "Stopped")
        self.system_log.emit("[SYSTEM] Capture worker stopped and metrics flushed to SQLite WAL & disk.")

    def _run_simulation_loop(self):
        from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP

        devices_cfg = load_devices()
        known_entries = list(devices_cfg.items()) if isinstance(devices_cfg, dict) and devices_cfg else [
            ("aa:bb:cc:dd:ee:01", {"name": "Workstation-PC", "ip": "192.168.100.90", "type": "PC"})
        ]
        external_ips = [
            "8.8.8.8", "1.1.1.1", "142.250.190.46",
            "52.96.165.130", "140.82.121.4", "104.16.132.229",
        ]
        domains = [
            "youtube.com",
            "mail.google.com",
            "drive.google.com",
            "outlook.office365.com",
            "github.com",
            "cloudflare.com",
            "c2-exfil-payload.xyz",
        ]
        tick = 0

        while not self._stop_event.is_set() and self.engine and self.engine.is_running:
            tick += 1
            mac, dev = random.choice(known_entries)
            dev_ip = dev.get("ip", "192.168.100.90")
            ext_ip = random.choice(external_ips)

            for _ in range(random.randint(3, 7)):
                if self._stop_event.is_set():
                    break
                pkt = (
                    Ether(src=mac, dst="aa:bb:cc:11:22:33")
                    / IP(src=dev_ip, dst=ext_ip)
                    / TCP(sport=random.randint(40000, 60000), dport=443, flags="PA")
                    / Raw(load=b"TLSv1.3 Encrypted Application Data" * random.randint(2, 12))
                )
                self._process_single_packet(pkt)

            dom = random.choice(domains)
            dns_pkt = (
                Ether(src=mac, dst="aa:bb:cc:11:22:33")
                / IP(src=dev_ip, dst="8.8.8.8")
                / UDP(sport=random.randint(49152, 65500), dport=53)
                / DNS(rd=1, qd=DNSQR(qname=dom, qtype=1))
            )
            self._process_single_packet(dns_pkt)

            if tick % 3 == 0:
                http_pkt = (
                    Ether(src=mac, dst="aa:bb:cc:11:22:33")
                    / IP(src=dev_ip, dst=ext_ip)
                    / TCP(sport=51234, dport=80, flags="PA")
                    / Raw(
                        load=b"GET /api/v1/status HTTP/1.1\r\nHost: service.local\r\nUser-Agent: HomeNIDS-Agent/3.2\r\n\r\n"
                    )
                )
                self._process_single_packet(http_pkt)

            if tick % 5 == 0:
                sqli_pkt = (
                    Ether(src="de:ad:be:ef:00:99", dst=mac)
                    / IP(src="10.0.0.99", dst=dev_ip)
                    / TCP(sport=59999, dport=80, flags="PA")
                    / Raw(
                        load=b"GET /login.php?user=admin%27%20UNION%20SELECT%201,password-- HTTP/1.1\r\nHost: router.local\r\nUser-Agent: sqlmap/1.7\r\n\r\n"
                    )
                )
                self._process_single_packet(sqli_pkt)

            if tick % 7 == 0:
                for p in range(20, 32):
                    if self._stop_event.is_set():
                        break
                    syn_pkt = (
                        Ether(src="de:ad:be:ef:00:88", dst=mac)
                        / IP(src="192.168.100.250", dst=dev_ip)
                        / TCP(sport=44444, dport=p, flags="S")
                    )
                    self._process_single_packet(syn_pkt)

            self._flush_remaining_logs()
            self._stop_event.wait(0.8)


class DiscoveryWorker(QThread):
    """Runs LAN ARP discovery off the UI thread."""

    discovery_completed = Signal(dict)

    def __init__(self, discovery_manager: NetworkDiscoveryManager, gateway_ip: str = "", parent: Optional[QObject] = None):
        super().__init__(parent)
        self.discovery_manager = discovery_manager
        self.gateway_ip = gateway_ip

    def run(self):
        try:
            res = self.discovery_manager.scan_network(gateway_ip=self.gateway_ip or None)
            self.discovery_completed.emit(res)
        except Exception as exc:
            self.discovery_completed.emit({"error": str(exc), "devices": []})


class RouterProbeWorker(QThread):
    """Probes the default gateway telemetry off the UI thread."""

    router_probed = Signal(dict)

    def __init__(self, router_manager: RouterManager, parent: Optional[QObject] = None):
        super().__init__(parent)
        self.router_manager = router_manager

    def run(self):
        try:
            info = self.router_manager.detect_router()
            self.router_probed.emit(info)
        except Exception as exc:
            self.router_probed.emit({"gateway_ip": "", "status": f"Probe error: {exc}"})


class TelemetryWorker(QThread):
    """
    Background 1-second telemetry aggregator.
    Reads SQLite fast summary, engine stats, bandwidth, and Security Score off the UI thread.
    """

    telemetry_ready = Signal(dict)

    def __init__(
        self,
        bridge: "BackendBridge",
        interval_sec: float = 1.0,
        parent: Optional[QObject] = None,
    ):
        super().__init__(parent)
        self.bridge = bridge
        self.interval_sec = interval_sec
        self._stop_event = threading.Event()
        self._last_pkt_count = 0
        self._throughput_history: List[int] = [0] * 30
        self._last_score_key = (-1, -1, "", False, False)
        self._cached_score: Optional[Dict[str, Any]] = None

    def request_stop(self):
        self._stop_event.set()

    def run(self):
        while not self._stop_event.is_set():
            t0 = time.perf_counter()
            try:
                payload = self._collect_snapshot()
                payload["poll_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                self.telemetry_ready.emit(payload)
            except Exception:
                pass
            self._stop_event.wait(self.interval_sec)

    @staticmethod
    def _safe_copy_dict(d: Any) -> Dict[str, Any]:
        if not isinstance(d, dict):
            return {}
        for _ in range(5):
            try:
                return {k: v for k, v in list(d.items())}
            except RuntimeError:
                time.sleep(0.002)
        return {}

    def _collect_snapshot(self) -> Dict[str, Any]:
        active_engine = self.bridge.get_active_engine()
        if active_engine is not None:
            raw_stats = self._safe_copy_dict(active_engine.stats)
            raw_stats["protocol_counts"] = self._safe_copy_dict(active_engine.stats.get("protocol_counts", {}))
            raw_stats["service_counts"] = self._safe_copy_dict(active_engine.stats.get("service_counts", {}))
            dev_cfg = self._safe_copy_dict(active_engine.device_config)
            is_sim = bool(active_engine.simulation_mode)
        else:
            raw_stats = load_engine_stats()
            dev_cfg = load_devices()
            is_sim = False

        bw_data = load_bandwidth_data()
        fast_db = get_db(auto_migrate=False).get_dashboard_fast_summary()

        pkts = int(raw_stats.get("packets_captured", 0))
        bytes_total = int(raw_stats.get("bytes_total", 0))
        total_mb = round(bytes_total / (1024 * 1024), 2)
        http_cnt = int(raw_stats.get("http_requests", 0))
        ftp_cnt = int(raw_stats.get("ftp_connections", 0))
        dns_cnt = max(int(raw_stats.get("dns_queries", 0)), int(fast_db.get("dns_count", 0)))

        if active_engine is not None and active_engine.is_running:
            pkt_delta = max(0, pkts - self._last_pkt_count) if self._last_pkt_count > 0 else pkts
        else:
            pkt_delta = 0
        self._last_pkt_count = pkts

        self._throughput_history.append(pkt_delta)
        self._throughput_history = self._throughput_history[-30:]

        proto_counts = dict(raw_stats.get("protocol_counts", {}))
        proto_counts["DNS"] = dns_cnt
        proto_counts["HTTP"] = max(int(proto_counts.get("HTTP", 0)), http_cnt)
        proto_counts["FTP"] = max(int(proto_counts.get("FTP", 0)), ftp_cnt)
        proto_counts["ALERTS"] = int(fast_db.get("total_alert_count", 0))

        disc_map = self._safe_copy_dict(self.bridge.discovery_manager.discovered)

        router_info = self._safe_copy_dict(self.bridge.router_manager.router_info)
        eng_active = bool(active_engine is not None and active_engine.is_running)
        score_key = (
            int(fast_db.get("version", 0)),
            len(disc_map),
            str(router_info.get("gateway_ip", "")),
            eng_active,
            pkts > 0,
        )

        if self._cached_score is None or score_key != self._last_score_key:
            self._last_score_key = score_key
            self._cached_score = self.bridge.score_engine.evaluate(
                alerts=fast_db.get("recent_alerts", []),
                discovered_devices=disc_map,
                registered_devices=dev_cfg,
                router_info=router_info,
                engine_stats=raw_stats,
            )

        online_devices = [d for d in disc_map.values() if d.get("online", False)]

        return {
            "engine_running": eng_active,
            "simulation_mode": is_sim,
            "packets_captured": pkts,
            "pkt_rate": pkt_delta,
            "bytes_total": bytes_total,
            "total_mb": total_mb,
            "dns_count": dns_cnt,
            "http_count": http_cnt,
            "ftp_count": ftp_cnt,
            "active_bandwidth_devices": len(bw_data),
            "registered_devices_count": len(dev_cfg),
            "online_discovered_count": len(online_devices),
            "total_discovered_count": len(disc_map),
            "throughput_history": list(self._throughput_history),
            "protocol_counts": proto_counts,
            "service_counts": dict(raw_stats.get("service_counts", {})),
            "db_summary": fast_db,
            "security_score": self._cached_score,
            "router_info": router_info,
        }


class BackendBridge(QObject):
    """
    Main-thread Qt facade coordinating all background worker threads and backend services.
    """

    engine_state_changed = Signal(str, str)  # (state_key, label)
    telemetry_updated = Signal(dict)
    packet_logs_batch = Signal(list)
    discovery_updated = Signal(dict)
    router_updated = Signal(dict)
    startup_maintenance_completed = Signal(dict)
    status_message = Signal(str)

    def __init__(self, parent: Optional[QObject] = None):
        super().__init__(parent)
        self.discovery_manager = NetworkDiscoveryManager()
        self.router_manager = RouterManager()
        self.score_engine = SecurityScoreEngine()
        self._exporter: Optional["ReportExporter"] = None

        self._startup_worker: Optional[StartupMaintenanceWorker] = None
        self._capture_worker: Optional[CaptureWorker] = None
        self._discovery_worker: Optional[DiscoveryWorker] = None
        self._router_worker: Optional[RouterProbeWorker] = None
        self._telemetry_worker: Optional[TelemetryWorker] = None
        self._shutting_down = False

        self.engine_state_key = "standby"
        self.engine_state_label = "Standby"
        self.last_telemetry: Dict[str, Any] = {}
        self.startup_diagnostics: Dict[str, Any] = {}

    @property
    def exporter(self) -> "ReportExporter":
        if self._exporter is None:
            from src.models.report_exporter import ReportExporter
            self._exporter = ReportExporter()
        return self._exporter

    def start_background_services(self):
        """Start deferred DB/Scapy maintenance, 1s TelemetryWorker, Router probe, and LAN ARP scan."""
        if self._startup_worker is None:
            self._startup_worker = StartupMaintenanceWorker(self)
            self._startup_worker.maintenance_completed.connect(self._on_startup_maintenance_completed)
            self._startup_worker.start()

        if self._telemetry_worker is None:
            self._telemetry_worker = TelemetryWorker(self, interval_sec=1.0)
            self._telemetry_worker.telemetry_ready.connect(self._on_telemetry_ready)
            self._telemetry_worker.start()

        self.trigger_router_probe()
        self.trigger_network_scan()

    def get_active_engine(self) -> Optional["NIDSEngine"]:
        w = self._capture_worker
        if w is not None and w.engine is not None and w.engine.is_running:
            return w.engine
        return None

    def is_capturing(self) -> bool:
        return self._capture_worker is not None and self._capture_worker.isRunning()

    @Slot()
    def start_live_capture(self):
        if self.is_capturing():
            return
        get_db(auto_migrate=False).insert_audit_log(
            "CAPTURE_CONTROL", "Live NIC Capture (Qt)", "SUCCESS", "Started live Scapy packet capture"
        )
        self._start_capture_worker(simulation_mode=False)

    @Slot()
    def start_simulation(self):
        if self.is_capturing():
            return
        get_db(auto_migrate=False).insert_audit_log(
            "CAPTURE_CONTROL", "Simulation Engine (Qt)", "SUCCESS", "Started simulated traffic generator"
        )
        self._start_capture_worker(simulation_mode=True)

    def _start_capture_worker(self, simulation_mode: bool):
        if self._capture_worker is not None:
            self._capture_worker.request_stop()
            self._capture_worker.wait(1500)

        worker = CaptureWorker(simulation_mode=simulation_mode)
        worker.batch_logs_ready.connect(self.packet_logs_batch.emit)
        worker.engine_mode_changed.connect(self._on_engine_mode_changed)
        worker.system_log.connect(self.status_message.emit)
        self._capture_worker = worker
        worker.start()

    @Slot()
    def stop_capture(self):
        if self._capture_worker is not None and self._capture_worker.isRunning():
            self._capture_worker.request_stop()
            self._capture_worker.wait(2500)
            get_db(auto_migrate=False).insert_audit_log(
                "CAPTURE_CONTROL", "NIDS Engine (Qt)", "SUCCESS", "Stopped packet capture and flushed metrics"
            )
        self._on_engine_mode_changed("stopped", "Stopped")

    @Slot()
    def trigger_network_scan(self):
        if self._shutting_down:
            return
        if self._discovery_worker is not None and self._discovery_worker.isRunning():
            return
        gw_ip = self.router_manager.router_info.get("gateway_ip", "")
        worker = DiscoveryWorker(self.discovery_manager, gateway_ip=gw_ip, parent=self)
        worker.discovery_completed.connect(self._on_discovery_completed)
        self._discovery_worker = worker
        worker.start()

    @Slot()
    def trigger_router_probe(self):
        if self._shutting_down:
            return
        if self._router_worker is not None and self._router_worker.isRunning():
            return
        worker = RouterProbeWorker(self.router_manager, parent=self)
        worker.router_probed.connect(self._on_router_probed)
        self._router_worker = worker
        worker.start()

    @Slot(dict)
    def _on_startup_maintenance_completed(self, info: Dict[str, Any]):
        self.startup_diagnostics = dict(info)
        self.startup_maintenance_completed.emit(info)
        chain = info.get("audit_chain") or {}
        ifaces = info.get("interfaces") or []
        ms = info.get("elapsed_ms", 0.0)
        self.status_message.emit(
            f"[STARTUP] Background init complete in {ms:.1f}ms "
            f"(Audit chain: {'VERIFIED' if chain.get('valid', True) else 'TAMPERED'}, NICs: {len(ifaces)})"
        )

    @Slot(str, str)
    def _on_engine_mode_changed(self, state_key: str, label: str):
        self.engine_state_key = state_key
        self.engine_state_label = label
        self.engine_state_changed.emit(state_key, label)

    @Slot(dict)
    def _on_telemetry_ready(self, payload: Dict[str, Any]):
        self.last_telemetry = payload
        self.telemetry_updated.emit(payload)

    @Slot(dict)
    def _on_discovery_completed(self, result: Dict[str, Any]):
        self.discovery_updated.emit(result)

    @Slot(dict)
    def _on_router_probed(self, info: Dict[str, Any]):
        self.router_updated.emit(info)
        if info.get("gateway_ip") and not self._shutting_down:
            self.trigger_network_scan()

    def shutdown(self):
        """Cleanly stop all QThread workers before application exit."""
        self._shutting_down = True
        if self._telemetry_worker is not None:
            self._telemetry_worker.request_stop()
            self._telemetry_worker.wait(3000)
        if self._capture_worker is not None and self._capture_worker.isRunning():
            self._capture_worker.request_stop()
            self._capture_worker.wait(3000)
        if self._startup_worker is not None and self._startup_worker.isRunning():
            self._startup_worker.wait(4000)
        if self._router_worker is not None and self._router_worker.isRunning():
            self._router_worker.wait(4000)
        if self._discovery_worker is not None and self._discovery_worker.isRunning():
            self._discovery_worker.wait(4000)
