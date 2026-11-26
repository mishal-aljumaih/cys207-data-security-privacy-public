"""
Home-NIDS v3.2 - Core Engine Package (Lazy PEP 562 Exports)
===========================================================
Defers importing heavy modules (`scapy`, `engine`, `ip_geolocation`, `threat_intel`)
until specifically requested, keeping Qt GUI startup under 1 second.
"""

from typing import Any

__all__ = [
    "NIDSEngine",
    "start_engine",
    "stop_engine",
    "MLThreatDetector",
    "ProtocolAnalyzer",
    "TrafficAnomalyDetector",
    "IPGeolocationService",
    "detect_threats",
    "process_dns_packet",
]


def __getattr__(name: str) -> Any:
    if name in ("NIDSEngine", "start_engine", "stop_engine"):
        from . import engine
        return getattr(engine, name)
    if name == "MLThreatDetector":
        from .ml_detector import MLThreatDetector
        return MLThreatDetector
    if name == "ProtocolAnalyzer":
        from .protocol_analyzer import ProtocolAnalyzer
        return ProtocolAnalyzer
    if name == "TrafficAnomalyDetector":
        from .traffic_anomaly import TrafficAnomalyDetector
        return TrafficAnomalyDetector
    if name == "IPGeolocationService":
        from .ip_geolocation import IPGeolocationService
        return IPGeolocationService
    if name == "detect_threats":
        from .detection import detect_threats
        return detect_threats
    if name == "process_dns_packet":
        from .dns import process_dns_packet
        return process_dns_packet
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
