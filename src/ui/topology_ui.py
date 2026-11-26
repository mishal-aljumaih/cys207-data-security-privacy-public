"""
Home-NIDS v2.9 - Enterprise SOC Live Network Topology Workstation
=================================================================
Interactive Tkinter Canvas radial topology with concentric subnet rings,
tactical HUD overlay, inferred link indicators, and an endpoint forensic
inspector panel.
"""

import math
import threading
import tkinter as tk
from tkinter import messagebox
from typing import Dict, Any, Optional

from .soc_widgets import COLORS, FONTS, create_page_header


class NetworkTopologyFrame(tk.Frame):
    """Enterprise SOC Interactive Network Topology & Asset Status Map."""

    def __init__(self, master, discovery_manager, router_manager):
        super().__init__(master, bg=COLORS["bg_root"])
        self.discovery = discovery_manager
        self.router = router_manager
        self._node_hitboxes: Dict[str, Dict[str, Any]] = {}
        self._selected_mac: Optional[str] = None
        self._is_scanning = False

        _, right = create_page_header(
            self,
            "Live Network Topology",
            "Radial LAN asset map, inferred gateway/ARP link paths, and endpoint trust control",
        )

        self.status_summary_var = tk.StringVar(value="GATEWAY: PENDING | ENDPOINTS: 0")
        tk.Label(
            right,
            textvariable=self.status_summary_var,
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["mono_bold"],
            padx=10,
            pady=5,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        ).pack(side=tk.LEFT, padx=(0, 8))

        self.refresh_btn = tk.Button(
            right,
            text="Scan & Refresh Topology",
            command=self.refresh_topology_async,
            bg=COLORS["accent_blue"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
        )
        self.refresh_btn.pack(side=tk.LEFT)

        # Tactical Legend Strip
        legend = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=12,
            pady=6,
        )
        legend.pack(fill=tk.X, padx=16, pady=(0, 8))

        tk.Label(
            legend,
            text="NODE CLASSIFICATION:",
            bg=COLORS["bg_card"],
            fg=COLORS["text_secondary"],
            font=FONTS["kpi_label"],
        ).pack(side=tk.LEFT, padx=(0, 8))

        for label, color in [
            ("GATEWAY / ROUTER", COLORS["accent_cyan"]),
            ("TRUSTED HOST", COLORS["normal"]),
            ("NEW / UNVERIFIED", COLORS["medium"]),
            ("UNTRUSTED / ISOLATED", COLORS["critical"]),
            ("OFFLINE CACHE", COLORS["text_secondary"]),
        ]:
            pill = tk.Frame(legend, bg=COLORS["bg_root"], highlightbackground=color, highlightthickness=1)
            pill.pack(side=tk.LEFT, padx=4)
            tk.Frame(pill, bg=color, width=6, height=16).pack(side=tk.LEFT, fill=tk.Y)
            tk.Label(
                pill,
                text=f" {label} ",
                bg=COLORS["bg_root"],
                fg=COLORS["text_primary"],
                font=FONTS["mono_sm"],
            ).pack(side=tk.LEFT)

        tk.Label(
            legend,
            text="LINK MODE: Dashed = Inferred Layer-2/ARP Path",
            bg=COLORS["bg_card"],
            fg=COLORS["text_secondary"],
            font=FONTS["mono_sm"],
        ).pack(side=tk.RIGHT)

        # Main Split Area: Radar Canvas (left) + Forensic Endpoint Drawer (right)
        body = tk.Frame(self, bg=COLORS["bg_root"])
        body.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 14))
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        canvas_card = tk.Frame(
            body,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        canvas_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        tk.Frame(canvas_card, bg=COLORS["accent_cyan"], height=2).pack(fill=tk.X, side=tk.TOP)

        self.canvas = tk.Canvas(
            canvas_card,
            bg=COLORS["bg_root"],
            highlightthickness=0,
        )
        self.canvas.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)
        self.canvas.bind("<Configure>", lambda _e: self.render_topology())
        self.canvas.bind("<Button-1>", self._on_canvas_click)

        # Right Inspector Drawer
        inspector_outer = tk.Frame(
            body,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            width=310,
        )
        inspector_outer.grid(row=0, column=1, sticky="nsew")
        inspector_outer.grid_propagate(False)
        tk.Frame(inspector_outer, bg=COLORS["accent_teal"], height=2).pack(fill=tk.X, side=tk.TOP)

        inspector = tk.Frame(inspector_outer, bg=COLORS["bg_card"], padx=14, pady=12)
        inspector.pack(fill=tk.BOTH, expand=True)

        tk.Label(
            inspector,
            text="ENDPOINT FORENSIC INSPECTOR",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["section"],
        ).pack(anchor=tk.W, pady=(0, 10))

        self.detail_vars: Dict[str, tk.StringVar] = {}
        detail_fields = [
            ("role", "NODE ROLE"),
            ("name", "HOSTNAME"),
            ("ip", "IPV4 ADDRESS"),
            ("mac", "MAC ADDRESS"),
            ("vendor", "OUI VENDOR"),
            ("type", "ASSET CLASS"),
            ("trust", "TRUST POSTURE"),
            ("state", "LINK STATE"),
            ("link_type", "TOPOLOGY PATH"),
            ("last_seen", "LAST OBSERVED"),
        ]
        for key, label in detail_fields:
            row = tk.Frame(inspector, bg=COLORS["bg_card"])
            row.pack(fill=tk.X, pady=3)
            tk.Label(
                row,
                text=f"{label}:",
                bg=COLORS["bg_card"],
                fg=COLORS["text_secondary"],
                font=FONTS["kpi_label"],
                width=14,
                anchor=tk.W,
            ).pack(side=tk.LEFT)
            var = tk.StringVar(value="-")
            self.detail_vars[key] = var
            tk.Label(
                row,
                textvariable=var,
                bg=COLORS["bg_card"],
                fg=COLORS["text_primary"],
                font=FONTS["mono"],
                anchor=tk.W,
                wraplength=165,
                justify=tk.LEFT,
            ).pack(side=tk.LEFT, fill=tk.X, expand=True)

        tk.Frame(inspector, bg=COLORS["border"], height=1).pack(fill=tk.X, pady=12)

        tk.Label(
            inspector,
            text="ASSET TRUST CONTROLS",
            bg=COLORS["bg_card"],
            fg=COLORS["text_secondary"],
            font=FONTS["kpi_label"],
        ).pack(anchor=tk.W, pady=(0, 6))

        self.trust_btn = tk.Button(
            inspector,
            text="Authorize as Trusted Endpoint",
            command=lambda: self._set_selected_trust(True),
            bg=COLORS["normal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            pady=6,
            cursor="hand2",
            state=tk.DISABLED,
        )
        self.trust_btn.pack(fill=tk.X, pady=(0, 6))

        self.untrust_btn = tk.Button(
            inspector,
            text="Flag Endpoint as Untrusted",
            command=lambda: self._set_selected_trust(False),
            bg=COLORS["medium"],
            fg="#0B1220",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            pady=6,
            cursor="hand2",
            state=tk.DISABLED,
        )
        self.untrust_btn.pack(fill=tk.X)

        self.render_topology()

    def refresh_topology_async(self):
        if self._is_scanning:
            return
        self._is_scanning = True
        self.refresh_btn.configure(state=tk.DISABLED, text="Scanning LAN...")

        def _worker():
            try:
                r_info = self.router.detect_router()
                gw_ip = r_info.get("gateway_ip") or None
                self.discovery.scan_network(gateway_ip=gw_ip)
            finally:
                try:
                    self.after(0, self._on_refresh_done)
                except Exception:
                    pass

        threading.Thread(target=_worker, daemon=True).start()

    def _on_refresh_done(self):
        self._is_scanning = False
        self.refresh_btn.configure(state=tk.NORMAL, text="Scan & Refresh Topology")
        self.render_topology()

    def _node_color(self, device: Dict[str, Any]) -> str:
        if not device.get("online", False):
            return COLORS["text_secondary"]
        trust = device.get("trust_status", "NEW / UNKNOWN")
        if trust in ("UNTRUSTED", "BLOCKED"):
            return COLORS["critical"]
        if trust == "NEW / UNKNOWN":
            return COLORS["medium"]
        return COLORS["normal"]

    def render_topology(self):
        c = self.canvas
        c.delete("all")
        self._node_hitboxes.clear()

        w = max(c.winfo_width(), 560)
        h = max(c.winfo_height(), 420)
        cx, cy = w / 2.0, h / 2.0

        # Draw subtle SOC coordinate grid & concentric range rings
        max_r = min(w, h) * 0.40
        for frac in (0.45, 0.75, 1.0):
            rg = max_r * frac
            c.create_oval(
                cx - rg, cy - rg, cx + rg, cy + rg,
                outline="#162235",
                width=1,
                dash=(3, 5),
            )
        c.create_line(cx - max_r - 20, cy, cx + max_r + 20, cy, fill="#131D2E", width=1)
        c.create_line(cx, cy - max_r - 20, cx, cy + max_r + 20, fill="#131D2E", width=1)

        router_info = self.router.router_info
        gw_ip = router_info.get("gateway_ip") or ""

        with self.discovery.lock:
            devices = list(self.discovery.discovered.values())

        ring_devices = [
            d for d in devices
            if not (gw_ip and d.get("ip") == gw_ip) and not d.get("is_gateway")
        ]
        ring_devices.sort(key=lambda d: (not d.get("online", False), d.get("ip", "")))

        online_cnt = sum(1 for d in ring_devices if d.get("online"))
        untrusted_cnt = sum(
            1 for d in ring_devices if d.get("trust_status") in ("UNTRUSTED", "BLOCKED", "NEW / UNKNOWN")
        )
        self.status_summary_var.set(
            f"GATEWAY: {gw_ip or 'N/A'} | ENDPOINTS: {len(ring_devices)} ({online_cnt} ONLINE)"
        )

        # Top-Left Tactical HUD Overlay
        c.create_rectangle(12, 12, 235, 84, fill=COLORS["bg_sidebar"], outline=COLORS["border"], width=1)
        c.create_text(22, 26, text="TOPOLOGY TELEMETRY HUD", anchor=tk.W, fill=COLORS["accent_cyan"], font=FONTS["kpi_label"])
        c.create_text(22, 45, text=f"GATEWAY IP : {gw_ip or 'NOT DETECTED'}", anchor=tk.W, fill=COLORS["text_primary"], font=FONTS["mono_sm"])
        c.create_text(22, 60, text=f"ENDPOINTS  : {online_cnt} ONLINE / {len(ring_devices)} TOTAL", anchor=tk.W, fill=COLORS["text_secondary"], font=FONTS["mono_sm"])
        c.create_text(22, 74, text=f"UNVERIFIED : {untrusted_cnt} FLAGGED", anchor=tk.W, fill=COLORS["medium"] if untrusted_cnt else COLORS["normal"], font=FONTS["mono_sm"])

        if not ring_devices:
            c.create_text(
                cx,
                cy + 85,
                text="No LAN endpoints discovered yet. Click 'Scan & Refresh Topology' to query ARP cache.",
                fill=COLORS["text_secondary"],
                font=FONTS["body"],
            )
        else:
            rx = max(145.0, min(w * 0.36, cx - 105))
            ry = max(125.0, min(h * 0.36, cy - 80))
            count = len(ring_devices)

            for idx, dev in enumerate(ring_devices):
                angle = (2 * math.pi * idx / count) - (math.pi / 2)
                nx = cx + rx * math.cos(angle)
                ny = cy + ry * math.sin(angle)

                color = self._node_color(dev)
                online = bool(dev.get("online"))
                link_color = color if online else COLORS["border"]

                c.create_line(
                    cx, cy, nx, ny,
                    fill=link_color,
                    width=1.5,
                    dash=(6, 4),
                )

                mac = dev.get("mac", f"node-{idx}")
                is_selected = (self._selected_mac == mac)
                r = 21 if is_selected else 17

                if is_selected:
                    c.create_oval(
                        nx - r - 5, ny - r - 5, nx + r + 5, ny + r + 5,
                        outline=COLORS["accent_cyan"],
                        width=1,
                        dash=(2, 2),
                    )

                c.create_oval(
                    nx - r, ny - r, nx + r, ny + r,
                    fill=COLORS["bg_sidebar"],
                    outline=COLORS["accent_cyan"] if is_selected else color,
                    width=2,
                )

                short_name = dev.get("known_name") or dev.get("hostname") or "Unknown"
                if short_name == "-":
                    short_name = dev.get("vendor", "Endpoint")
                if len(short_name) > 18:
                    short_name = short_name[:16] + ".."

                c.create_text(
                    nx, ny - r - 12,
                    text=short_name,
                    fill=COLORS["text_primary"],
                    font=("Segoe UI", 8, "bold"),
                )
                c.create_text(
                    nx, ny + r + 11,
                    text=dev.get("ip", ""),
                    fill=COLORS["text_secondary"],
                    font=FONTS["mono_sm"],
                )
                c.create_text(
                    nx, ny,
                    text="ON" if online else "OFF",
                    fill=color,
                    font=("Consolas", 8, "bold"),
                )

                self._node_hitboxes[mac] = {
                    "x": nx,
                    "y": ny,
                    "r": r + 7,
                    "kind": "device",
                    "data": dev,
                }

        # Central Router Node
        rr = 30
        gw_selected = (self._selected_mac == "__ROUTER__")
        c.create_oval(
            cx - rr - 5, cy - rr - 5, cx + rr + 5, cy + rr + 5,
            outline=COLORS["border"],
            width=1,
        )
        c.create_oval(
            cx - rr, cy - rr, cx + rr, cy + rr,
            fill=COLORS["bg_sidebar"],
            outline="#ffffff" if gw_selected else COLORS["accent_cyan"],
            width=2,
        )
        c.create_text(
            cx, cy - 6,
            text="GATEWAY",
            fill=COLORS["accent_cyan"],
            font=("Consolas", 8, "bold"),
        )
        c.create_text(
            cx, cy + 8,
            text=gw_ip or "N/A",
            fill=COLORS["text_primary"],
            font=FONTS["mono_sm"],
        )
        self._node_hitboxes["__ROUTER__"] = {
            "x": cx,
            "y": cy,
            "r": rr + 7,
            "kind": "router",
            "data": router_info,
        }

        if self._selected_mac and self._selected_mac in self._node_hitboxes:
            self._populate_inspector(self._node_hitboxes[self._selected_mac])

    def _on_canvas_click(self, event):
        for key, info in self._node_hitboxes.items():
            dx = event.x - info["x"]
            dy = event.y - info["y"]
            if (dx * dx + dy * dy) <= (info["r"] * info["r"]):
                self._selected_mac = key
                self._populate_inspector(info)
                self.render_topology()
                return

    def _populate_inspector(self, node_info: Dict[str, Any]):
        if node_info["kind"] == "router":
            r = node_info["data"]
            self.detail_vars["role"].set("DEFAULT GATEWAY")
            self.detail_vars["name"].set(r.get("hostname", "-"))
            self.detail_vars["ip"].set(r.get("gateway_ip") or "Not Detected")
            self.detail_vars["mac"].set(r.get("mac") or "-")
            self.detail_vars["vendor"].set(r.get("manufacturer") or "Unknown")
            self.detail_vars["type"].set(r.get("model") or "Gateway Router")
            self.detail_vars["trust"].set("CORE INFRASTRUCTURE")
            self.detail_vars["state"].set(r.get("status") or "Unknown")
            self.detail_vars["link_type"].set("Primary Default Route")
            self.detail_vars["last_seen"].set("Active")
            self.trust_btn.configure(state=tk.DISABLED)
            self.untrust_btn.configure(state=tk.DISABLED)
        else:
            d = node_info["data"]
            self.detail_vars["role"].set("LAN ENDPOINT")
            self.detail_vars["name"].set(d.get("known_name") or d.get("hostname") or "-")
            self.detail_vars["ip"].set(d.get("ip", "-"))
            self.detail_vars["mac"].set(d.get("mac", "-"))
            self.detail_vars["vendor"].set(d.get("vendor", "Unknown"))
            self.detail_vars["type"].set(d.get("device_type", "Network Device"))
            self.detail_vars["trust"].set(d.get("trust_status", "NEW / UNKNOWN"))
            self.detail_vars["state"].set("ONLINE" if d.get("online") else "OFFLINE")
            self.detail_vars["link_type"].set("Inferred LAN Path (ARP)")
            self.detail_vars["last_seen"].set(d.get("last_seen", "-"))
            self.trust_btn.configure(state=tk.NORMAL)
            self.untrust_btn.configure(state=tk.NORMAL)

    def _set_selected_trust(self, trusted: bool):
        if not self._selected_mac or self._selected_mac == "__ROUTER__":
            return
        res = self.discovery.set_trust_status(self._selected_mac, trusted)
        if res.get("ok"):
            self.render_topology()
        else:
            messagebox.showerror("Trust Update Failed", res.get("message", "Could not update device trust."))
