"""
Home-NIDS v2.5 - Router Detection & Secure Configuration UI
===========================================================
"""

import threading
import tkinter as tk
from tkinter import ttk, messagebox

from .soc_widgets import COLORS, FONTS, create_page_header


class RouterManagementFrame(tk.Frame):
    """Gateway/Router Detection, Status, Authenticated Integration, and Safe Config."""

    def __init__(self, master, router_manager):
        super().__init__(master, bg=COLORS["bg_root"])
        self.router = router_manager

        _, right = create_page_header(
            self,
            "Gateway & Router Management",
            "Default gateway hardware identification, reachability telemetry, and authenticated API guard",
        )

        self.detect_btn = tk.Button(
            right,
            text="Detect Router",
            command=self.detect_async,
            bg=COLORS["accent_blue"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
        )
        self.detect_btn.pack(side=tk.RIGHT)

        # Router Info Card
        info_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=16,
            pady=12,
        )
        info_card.pack(fill=tk.X, padx=20, pady=6)

        tk.Label(
            info_card,
            text="Detected Default Gateway & Hardware Identity",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["subtitle"],
        ).grid(row=0, column=0, columnspan=4, sticky=tk.W, pady=(0, 8))

        self.info_vars = {}
        fields = [
            ("gateway_ip", "Gateway IP:"),
            ("mac", "Router MAC:"),
            ("manufacturer", "Manufacturer:"),
            ("model", "Model / Banner:"),
            ("hostname", "Hostname:"),
            ("status", "Connection Status:"),
            ("api_reason", "API Capability:"),
            ("auth_state", "Auth Session:"),
        ]
        for idx, (key, label) in enumerate(fields):
            r = 1 + (idx // 2)
            c = (idx % 2) * 2
            tk.Label(
                info_card,
                text=label,
                bg=COLORS["bg_card"],
                fg=COLORS["text_secondary"],
                font=FONTS["body_bold"],
            ).grid(row=r, column=c, sticky=tk.W, padx=(4, 8), pady=4)
            v = tk.StringVar(value="-")
            self.info_vars[key] = v
            tk.Label(
                info_card,
                textvariable=v,
                bg=COLORS["bg_card"],
                fg=COLORS["text_primary"],
                font=FONTS["mono_bold"],
                wraplength=360,
                justify=tk.LEFT,
            ).grid(row=r, column=c + 1, sticky=tk.W, padx=(0, 20), pady=4)
        info_card.columnconfigure(1, weight=1)
        info_card.columnconfigure(3, weight=1)

        # Integration & Authentication Card
        auth_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=16,
            pady=12,
        )
        auth_card.pack(fill=tk.X, padx=20, pady=8)

        tk.Label(
            auth_card,
            text="Secure Router API Integration & Authentication",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_teal"],
            font=FONTS["subtitle"],
        ).grid(row=0, column=0, columnspan=4, sticky=tk.W, pady=(0, 8))

        tk.Label(
            auth_card, text="API Type:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["body_bold"]
        ).grid(row=1, column=0, sticky=tk.W, padx=6, pady=5)
        self.api_type_var = tk.StringVar(value="none")
        ttk.Combobox(
            auth_card,
            textvariable=self.api_type_var,
            values=("none", "openwrt_luci", "custom_rest"),
            state="readonly",
            width=22,
        ).grid(row=1, column=1, sticky=tk.W, padx=6, pady=5)

        tk.Label(
            auth_card, text="API URL:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["body_bold"]
        ).grid(row=1, column=2, sticky=tk.W, padx=6, pady=5)
        self.ent_url = tk.Entry(
            auth_card,
            font=FONTS["mono"],
            bg=COLORS["bg_input"],
            fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"],
            relief=tk.FLAT,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.ent_url.grid(row=1, column=3, sticky=tk.EW, padx=6, pady=5, ipady=4)

        tk.Label(
            auth_card, text="Username:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["body_bold"]
        ).grid(row=2, column=0, sticky=tk.W, padx=6, pady=5)
        self.ent_user = tk.Entry(
            auth_card,
            font=FONTS["mono"],
            bg=COLORS["bg_input"],
            fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"],
            relief=tk.FLAT,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.ent_user.grid(row=2, column=1, sticky=tk.EW, padx=6, pady=5, ipady=4)

        tk.Label(
            auth_card, text="Password:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["body_bold"]
        ).grid(row=2, column=2, sticky=tk.W, padx=6, pady=5)
        self.ent_pass = tk.Entry(
            auth_card,
            show="*",
            font=FONTS["mono"],
            bg=COLORS["bg_input"],
            fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"],
            relief=tk.FLAT,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.ent_pass.grid(row=2, column=3, sticky=tk.EW, padx=6, pady=5, ipady=4)

        auth_btns = tk.Frame(auth_card, bg=COLORS["bg_card"])
        auth_btns.grid(row=3, column=0, columnspan=4, sticky=tk.W, pady=(10, 2))

        tk.Button(
            auth_btns,
            text="Save Integration",
            command=self._save_integration,
            bg=COLORS["border"],
            fg=COLORS["text_primary"],
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=(0, 8))

        tk.Button(
            auth_btns,
            text="Authenticate Session",
            command=self._authenticate,
            bg=COLORS["normal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=8)

        auth_card.columnconfigure(1, weight=1)
        auth_card.columnconfigure(3, weight=2)

        # Router Settings Modification Card (Guarded by Auth + Confirmation)
        cfg_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
            padx=16,
            pady=12,
        )
        cfg_card.pack(fill=tk.X, padx=20, pady=8)

        tk.Label(
            cfg_card,
            text="Supported Router Settings (Requires Authentication & Confirmation)",
            bg=COLORS["bg_card"],
            fg=COLORS["warning"],
            font=FONTS["subtitle"],
        ).grid(row=0, column=0, columnspan=4, sticky=tk.W, pady=(0, 8))

        tk.Label(
            cfg_card, text="Setting Key:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["body_bold"]
        ).grid(row=1, column=0, sticky=tk.W, padx=6, pady=5)
        self.setting_key_var = tk.StringVar(value="dns_server")
        ttk.Combobox(
            cfg_card,
            textvariable=self.setting_key_var,
            values=("dns_server", "firewall_mode", "guest_wifi_enabled", "upnp_enabled"),
            width=24,
        ).grid(row=1, column=1, sticky=tk.W, padx=6, pady=5)

        tk.Label(
            cfg_card, text="New Value:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["body_bold"]
        ).grid(row=1, column=2, sticky=tk.W, padx=6, pady=5)
        self.ent_setting_val = tk.Entry(
            cfg_card,
            font=FONTS["mono"],
            bg=COLORS["bg_input"],
            fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"],
            relief=tk.FLAT,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.ent_setting_val.grid(row=1, column=3, sticky=tk.EW, padx=6, pady=5, ipady=4)

        self.apply_btn = tk.Button(
            cfg_card,
            text="Apply Setting (Requires Auth)",
            command=self._apply_setting,
            bg=COLORS["danger"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=14,
            pady=6,
            cursor="hand2",
        )
        self.apply_btn.grid(row=2, column=0, columnspan=4, sticky=tk.W, padx=6, pady=(10, 2))
        cfg_card.columnconfigure(3, weight=1)

        self._sync_ui()

    def detect_async(self):
        self.detect_btn.configure(state=tk.DISABLED, text="Detecting...")

        def _worker():
            self.router.detect_router()
            try:
                self.after(0, self._on_detected)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    def _on_detected(self):
        self.detect_btn.configure(state=tk.NORMAL, text="Detect Router")
        self._sync_ui()

    def _sync_ui(self):
        info = self.router.router_info
        self.info_vars["gateway_ip"].set(info.get("gateway_ip") or "Not Detected")
        self.info_vars["mac"].set(info.get("mac") or "-")
        self.info_vars["manufacturer"].set(info.get("manufacturer") or "Unknown")
        self.info_vars["model"].set(info.get("model") or "Not Exposed")
        self.info_vars["hostname"].set(info.get("hostname") or "-")
        self.info_vars["status"].set(info.get("status") or "Unknown")
        self.info_vars["api_reason"].set(info.get("api_reason") or "Read-Only")
        if info.get("api_type") in ("none", "openwrt_luci", "custom_rest"):
            self.api_type_var.set(info.get("api_type"))
        auth_txt = (
            f"AUTHENTICATED ({info.get('username', '')})"
            if info.get("authenticated")
            else "UNAUTHENTICATED (Read-Only)"
        )
        self.info_vars["auth_state"].set(auth_txt)
        can_mod, _ = self.router.can_modify_settings()
        self.apply_btn.configure(state=tk.NORMAL if can_mod else tk.DISABLED)

    def _save_integration(self):
        res = self.router.configure_integration(
            self.api_type_var.get(),
            self.ent_url.get(),
            self.ent_user.get(),
        )
        self._sync_ui()
        if res.get("ok"):
            messagebox.showinfo("Integration Saved", "Router integration settings updated. Please authenticate before modifying settings.")
        else:
            messagebox.showerror("Configuration Error", res.get("message", "Invalid configuration."))

    def _authenticate(self):
        res = self.router.authenticate(self.ent_user.get(), self.ent_pass.get())
        self._sync_ui()
        if res.get("ok"):
            messagebox.showinfo("Authenticated", res.get("message", "Authenticated."))
        else:
            messagebox.showwarning("Authentication Failed", res.get("message", "Could not authenticate."))

    def _apply_setting(self):
        can_mod, reason = self.router.can_modify_settings()
        if not can_mod:
            messagebox.showwarning("Permission Required", reason)
            return
        key = self.setting_key_var.get().strip()
        val = self.ent_setting_val.get().strip()
        if not key or not val:
            messagebox.showwarning("Missing Input", "Please provide both a setting key and a value.")
            return
        if not messagebox.askyesno(
            "Confirm Router Change",
            f"Apply setting '{key} = {val}' to router {self.router.router_info.get('gateway_ip')}?",
        ):
            return
        res = self.router.apply_setting(key, val, confirmed=True)
        if res.get("ok"):
            messagebox.showinfo("Setting Applied", res.get("message", "Success"))
        else:
            messagebox.showerror("Update Failed", res.get("message", "Failed to apply setting."))
