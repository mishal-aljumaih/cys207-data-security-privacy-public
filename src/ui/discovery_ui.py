"""
Home-NIDS v2.5 - Device Discovery & Trust Management UI
=======================================================
"""

import threading
import tkinter as tk
from tkinter import ttk, messagebox

from .soc_widgets import COLORS, FONTS, create_page_header


class DeviceDiscoveryFrame(tk.Frame):
    """Automatic LAN Device Discovery, Trust Assignment, Safe Blocking, and History."""

    def __init__(self, master, discovery_manager, router_manager=None):
        super().__init__(master, bg=COLORS["bg_root"])
        self.discovery = discovery_manager
        self.router_manager = router_manager

        _, right = create_page_header(
            self,
            "LAN Device Discovery & Trust Control",
            "Active ARP table reconciliation, OUI vendor fingerprinting, and connection audit log",
        )

        self.scan_btn = tk.Button(
            right,
            text="Scan Network",
            command=self.run_scan_async,
            bg=COLORS["accent_blue"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
        )
        self.scan_btn.pack(side=tk.RIGHT)

        # Summary Banner
        self.summary_var = tk.StringVar(value="Click 'Scan Network Now' to discover devices on the LAN.")
        self.summary_lbl = tk.Label(
            self,
            textvariable=self.summary_var,
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["body_bold"],
            anchor=tk.W,
            padx=14,
            pady=8,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.summary_lbl.pack(fill=tk.X, padx=20, pady=(0, 8))

        # Discovered Devices Table
        dev_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=10,
            pady=8,
        )
        dev_card.pack(fill=tk.BOTH, expand=True, padx=20, pady=4)

        tk.Label(
            dev_card,
            text="Discovered LAN Devices (Compared Against Known Registry)",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["subtitle"],
        ).pack(anchor=tk.W, pady=(0, 6))

        cols = ("ip", "mac", "hostname", "vendor", "type", "trust", "isolation", "online", "last_seen")
        self.tree = ttk.Treeview(dev_card, columns=cols, show="headings", style="Dark.Treeview", height=9)
        self.tree.heading("ip", text="IP Address")
        self.tree.heading("mac", text="MAC Address")
        self.tree.heading("hostname", text="Hostname")
        self.tree.heading("vendor", text="Vendor (OUI)")
        self.tree.heading("type", text="Device Type")
        self.tree.heading("trust", text="Trust Status")
        self.tree.heading("isolation", text="Verified Isolation State")
        self.tree.heading("online", text="State")
        self.tree.heading("last_seen", text="Last Seen")

        self.tree.column("ip", width=105)
        self.tree.column("mac", width=125)
        self.tree.column("hostname", width=125)
        self.tree.column("vendor", width=130)
        self.tree.column("type", width=110)
        self.tree.column("trust", width=105, anchor=tk.CENTER)
        self.tree.column("isolation", width=185, anchor=tk.CENTER)
        self.tree.column("online", width=70, anchor=tk.CENTER)
        self.tree.column("last_seen", width=130, anchor=tk.CENTER)

        self.tree.tag_configure("trusted", foreground="#4ade80")
        self.tree.tag_configure("unknown", foreground="#fbbf24")
        self.tree.tag_configure("untrusted", foreground="#f87171")
        self.tree.tag_configure("offline", foreground="#64748b")

        sb = ttk.Scrollbar(dev_card, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscroll=sb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb.pack(side=tk.RIGHT, fill=tk.Y)

        # Action Bar
        act_bar = tk.Frame(self, bg=COLORS["bg_root"])
        act_bar.pack(fill=tk.X, padx=20, pady=6)

        tk.Button(
            act_bar,
            text="Trust Selected Device",
            command=lambda: self._set_selected_trust(True),
            bg=COLORS["normal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=(0, 8))

        tk.Button(
            act_bar,
            text="Mark Untrusted",
            command=lambda: self._set_selected_trust(False),
            bg=COLORS["medium"],
            fg="#0B1220",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=8)

        tk.Button(
            act_bar,
            text="Quarantine Endpoint (Verified)",
            command=self._quarantine_selected,
            bg=COLORS["critical"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=8)

        tk.Button(
            act_bar,
            text="Restore / Unquarantine",
            command=self._unquarantine_selected,
            bg=COLORS["accent_teal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=8)

        # Connection / Disconnection History Table
        hist_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=10,
            pady=8,
        )
        hist_card.pack(fill=tk.BOTH, expand=True, padx=20, pady=(4, 16))

        tk.Label(
            hist_card,
            text="Device Connection & Disconnection History",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_teal"],
            font=FONTS["subtitle"],
        ).pack(anchor=tk.W, pady=(0, 6))

        h_cols = ("timestamp", "event", "ip", "mac", "vendor", "details")
        self.hist_tree = ttk.Treeview(hist_card, columns=h_cols, show="headings", style="Dark.Treeview", height=6)
        self.hist_tree.heading("timestamp", text="Timestamp")
        self.hist_tree.heading("event", text="Event")
        self.hist_tree.heading("ip", text="IP Address")
        self.hist_tree.heading("mac", text="MAC Address")
        self.hist_tree.heading("vendor", text="Vendor")
        self.hist_tree.heading("details", text="Details")

        self.hist_tree.column("timestamp", width=145)
        self.hist_tree.column("event", width=120, anchor=tk.CENTER)
        self.hist_tree.column("ip", width=115)
        self.hist_tree.column("mac", width=135)
        self.hist_tree.column("vendor", width=140)
        self.hist_tree.column("details", width=310)

        hsb = ttk.Scrollbar(hist_card, orient=tk.VERTICAL, command=self.hist_tree.yview)
        self.hist_tree.configure(yscroll=hsb.set)
        self.hist_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        hsb.pack(side=tk.RIGHT, fill=tk.Y)

    def _selected_mac(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showwarning("No Selection", "Please select a device from the list first.")
            return None
        vals = self.tree.item(sel[0], "values")
        return vals[1] if len(vals) > 1 else None

    def _set_selected_trust(self, trusted: bool):
        mac = self._selected_mac()
        if not mac:
            return
        res = self.discovery.set_trust_status(mac, trusted)
        if res.get("ok"):
            self._render_state()
        else:
            messagebox.showerror("Trust Update Failed", res.get("message", "Unknown error"))

    def _quarantine_selected(self):
        mac = self._selected_mac()
        if not mac:
            return
        if not messagebox.askyesno(
            "Confirm Endpoint Quarantine",
            f"Quarantine device {mac}?\n\n"
            "Proposed Action:\n"
            "1. If a verified Router Write API is authenticated, block MAC on router.\n"
            "2. Otherwise, if running as Administrator, apply a verified Windows Firewall block rule.\n"
            "3. If neither blocking mechanism is available, mark the device UNTRUSTED (Monitored Only — Not Blocked).",
        ):
            return
        res = self.discovery.quarantine_device(mac, router_manager=self.router_manager, confirmed=True)
        self._render_state()
        if res.get("blocked"):
            messagebox.showinfo("Quarantine Verified", res.get("message", "Device blocked and verified."))
        else:
            messagebox.showwarning("Untrusted Only (Not Blocked)", res.get("message", "Marked untrusted only."))

    def _unquarantine_selected(self):
        mac = self._selected_mac()
        if not mac:
            return
        if not messagebox.askyesno(
            "Confirm Restore / Unquarantine",
            f"Remove quarantine isolation for {mac} and restore endpoint status?",
        ):
            return
        restore_trust = messagebox.askyesno(
            "Restore Trust Level",
            f"Mark {mac} as TRUSTED? (Click 'No' to keep it as UNTRUSTED without active blocking.)",
        )
        res = self.discovery.unquarantine_device(mac, restore_trusted=restore_trust, confirmed=True)
        self._render_state()
        if res.get("ok"):
            messagebox.showinfo("Unquarantine Complete", res.get("message", "Device restored."))
        else:
            messagebox.showerror("Unquarantine Failed", res.get("message", "Could not unquarantine."))

    def run_scan_async(self):
        self.scan_btn.configure(state=tk.DISABLED, text="Scanning...")

        def _worker():
            gw_ip = None
            if self.router_manager:
                gw_ip = self.router_manager.router_info.get("gateway_ip") or None
            scan_res = self.discovery.scan_network(gateway_ip=gw_ip)
            try:
                self.after(0, lambda: self._on_scan_complete(scan_res))
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def _on_scan_complete(self, scan_res):
        self.scan_btn.configure(state=tk.NORMAL, text="Scan Network")
        susp_count = len(scan_res.get("suspicious_devices", []))
        new_count = len(scan_res.get("new_devices", []))
        online_count = scan_res.get("online_count", 0)
        total = scan_res.get("total", 0)
        self.summary_var.set(
            f"LAN Scan Complete — Total: {total} | Online: {online_count} | "
            f"New Devices: {new_count} | Unknown/Untrusted: {susp_count}"
        )
        if susp_count > 0:
            self.summary_lbl.configure(fg=COLORS["warning"])
        else:
            self.summary_lbl.configure(fg=COLORS["success"])
        self._render_state()

    def _render_state(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        with self.discovery.lock:
            devices = sorted(
                self.discovery.discovered.values(),
                key=lambda d: (not d.get("online", False), d.get("trust_status") == "TRUSTED", d.get("ip", "")),
            )
        for d in devices:
            trust = d.get("trust_status", "NEW / UNKNOWN")
            online = bool(d.get("online"))
            if not online:
                tag = "offline"
            elif trust in ("UNTRUSTED", "BLOCKED"):
                tag = "untrusted"
            elif trust == "NEW / UNKNOWN":
                tag = "unknown"
            else:
                tag = "trusted"

            isolation = d.get("isolation_mechanism") or (
                "UNTRUSTED (NOT BLOCKED)" if trust == "UNTRUSTED" else "NONE"
            )
            self.tree.insert(
                "",
                tk.END,
                values=(
                    d.get("ip", ""),
                    d.get("mac", ""),
                    d.get("hostname", "-"),
                    d.get("vendor", "Unknown"),
                    d.get("device_type", "Network Device"),
                    trust,
                    isolation,
                    "ONLINE" if online else "OFFLINE",
                    d.get("last_seen", ""),
                ),
                tags=(tag,),
            )

        for item in self.hist_tree.get_children():
            self.hist_tree.delete(item)
        for h in self.discovery.get_history(150):
            self.hist_tree.insert(
                "",
                tk.END,
                values=(
                    h.get("timestamp", ""),
                    h.get("event", ""),
                    h.get("ip", ""),
                    h.get("mac", ""),
                    h.get("vendor", ""),
                    h.get("details", ""),
                ),
            )
