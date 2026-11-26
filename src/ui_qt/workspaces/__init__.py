"""
Home-NIDS v3.2 - Consolidated 4-Workspace Views (Lazy PEP 562 Package)
=======================================================================
Defers importing non-visible workspaces (`InvestigateWorkspace`, `NetworkWorkspace`,
`SystemWorkspace`) until accessed, keeping Qt startup instantaneous.
"""

from typing import Any

from .monitor_ws import MonitorWorkspace

__all__ = [
    "MonitorWorkspace",
    "InvestigateWorkspace",
    "NetworkWorkspace",
    "SystemWorkspace",
]


def __getattr__(name: str) -> Any:
    if name == "InvestigateWorkspace":
        from .investigate_ws import InvestigateWorkspace
        return InvestigateWorkspace
    if name == "NetworkWorkspace":
        from .network_ws import NetworkWorkspace
        return NetworkWorkspace
    if name == "SystemWorkspace":
        from .system_ws import SystemWorkspace
        return SystemWorkspace
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
