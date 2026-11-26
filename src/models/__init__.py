"""
Home-NIDS v2 - Data Models & Storage Package
============================================
"""

from .devices import (
    load_devices,
    save_devices,
    add_device,
    remove_device,
    update_device,
    find_device,
    initialize_device,
    is_local_device,
)
from .storage import (
    save_bandwidth_data,
    load_bandwidth_data,
    save_dns_data,
    load_dns_data,
    log_security_event,
    load_alerts,
    load_alerts_paginated,
    clear_security_alerts,
    save_engine_stats,
    load_engine_stats,
    save_protocol_event,
    load_protocol_events,
)
from .database import HomeNIDSDatabase, get_db


def __getattr__(name: str):
    if name == "ReportExporter":
        from .report_exporter import ReportExporter
        return ReportExporter
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

__all__ = [
    "load_devices",
    "save_devices",
    "add_device",
    "remove_device",
    "update_device",
    "find_device",
    "initialize_device",
    "is_local_device",
    "save_bandwidth_data",
    "load_bandwidth_data",
    "save_dns_data",
    "load_dns_data",
    "log_security_event",
    "load_alerts",
    "load_alerts_paginated",
    "clear_security_alerts",
    "save_engine_stats",
    "load_engine_stats",
    "save_protocol_event",
    "load_protocol_events",
    "ReportExporter",
    "HomeNIDSDatabase",
    "get_db",
]
