"""
Home-NIDS v2.9 - Enterprise SOC Device Registry & Bandwidth Accounting UI
=========================================================================
"""

import tkinter as tk
from tkinter import ttk, messagebox
from .soc_widgets import COLORS, FONTS, create_page_header
from ..models import devices
from ..models.storage import load_bandwidth_data


class DeviceManagerFrame(tk.Frame):
    """Enterprise SOC Authorized Asset Registry & Bandwidth Breakdown."""

    def __init__(self, master):
        super().__init__(master, bg=COLORS["bg_root"])
        self.master = master
        self.device_config = devices.load_devices()

        _, right = create_page_header(
            self,
            "Authorized Asset Registry",
            "Known endpoint inventory, upload/download/local traffic accounting, and CRUD management",
        )

        self.summary_var = tk.StringVar(value="REGISTERED: 0 | ACTIVE: 0")
        tk.Label(
            right,
            textvariable=self.summary_var,
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["mono_bold"],
            padx=10,
            pady=5,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        ).pack(side=tk.LEFT, padx=(0, 8))

        tk.Button(
            right,
            text="Refresh Registry",
            command=self.refresh_list,
            bg=COLORS["accent_blue"],
            fg="#ffffff",
            activebackground=COLORS["border"],
            activeforeground="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT)

        list_card = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        list_card.pack(pady=(0, 8), padx=16, fill=tk.BOTH, expand=True)
        tk.Frame(list_card, bg=COLORS["accent_cyan"], height=2).pack(fill=tk.X, side=tk.TOP)

        columns = ("mac", "name", "ip", "type", "packets", "up_mb", "down_mb", "total_mb", "last_seen")
        self.tree = ttk.Treeview(
            list_card,
            columns=columns,
            show="headings",
            style="Dark.Treeview",
        )

        self.tree.heading("mac", text="MAC ADDRESS")
        self.tree.heading("name", text="ASSET NAME")
        self.tree.heading("ip", text="IPV4 ADDRESS")
        self.tree.heading("type", text="ASSET CLASS")
        self.tree.heading("packets", text="PACKETS")
        self.tree.heading("up_mb", text="UPLOAD (MB)")
        self.tree.heading("down_mb", text="DOWNLOAD (MB)")
        self.tree.heading("total_mb", text="TOTAL (MB)")
        self.tree.heading("last_seen", text="LAST OBSERVED")

        self.tree.column("mac", width=135)
        self.tree.column("name", width=145)
        self.tree.column("ip", width=115)
        self.tree.column("type", width=110)
        self.tree.column("packets", width=80, anchor=tk.E)
        self.tree.column("up_mb", width=95, anchor=tk.E)
        self.tree.column("down_mb", width=105, anchor=tk.E)
        self.tree.column("total_mb", width=95, anchor=tk.E)
        self.tree.column("last_seen", width=140, anchor=tk.CENTER)

        self.tree.bind("<<TreeviewSelect>>", self.handle_selection)

        scrollbar = ttk.Scrollbar(list_card, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscroll=scrollbar.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=1, pady=1)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Bottom CRUD Form Card
        input_outer = tk.Frame(
            self,
            bg=COLORS["bg_card"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        input_outer.pack(pady=(0, 14), padx=16, fill=tk.X)
        tk.Frame(input_outer, bg=COLORS["accent_teal"], height=2).pack(fill=tk.X, side=tk.TOP)

        input_card = tk.Frame(input_outer, bg=COLORS["bg_card"], padx=14, pady=12)
        input_card.pack(fill=tk.X)

        tk.Label(
            input_card,
            text="REGISTER OR MODIFY AUTHORIZED ENDPOINT",
            bg=COLORS["bg_card"],
            fg=COLORS["accent_cyan"],
            font=FONTS["section"],
        ).grid(row=0, column=0, columnspan=4, sticky=tk.W, pady=(0, 8))

        tk.Label(
            input_card, text="MAC ADDRESS:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).grid(row=1, column=0, sticky=tk.W, padx=6, pady=5)
        self.ent_mac = tk.Entry(
            input_card,
            font=FONTS["mono_bold"],
            bg=COLORS["bg_input"],
            fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"],
            disabledbackground="#131C2B",
            disabledforeground=COLORS["text_muted"],
            relief=tk.FLAT,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.ent_mac.grid(row=1, column=1, sticky=tk.EW, padx=6, pady=5, ipady=3)

        tk.Label(
            input_card, text="ASSET NAME:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).grid(row=1, column=2, sticky=tk.W, padx=6, pady=5)
        self.ent_name = tk.Entry(
            input_card,
            font=FONTS["body"],
            bg=COLORS["bg_input"],
            fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"],
            relief=tk.FLAT,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.ent_name.grid(row=1, column=3, sticky=tk.EW, padx=6, pady=5, ipady=3)

        tk.Label(
            input_card, text="IPV4 ADDRESS:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).grid(row=2, column=0, sticky=tk.W, padx=6, pady=5)
        self.ent_ip = tk.Entry(
            input_card,
            font=FONTS["mono_bold"],
            bg=COLORS["bg_input"],
            fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"],
            relief=tk.FLAT,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.ent_ip.grid(row=2, column=1, sticky=tk.EW, padx=6, pady=5, ipady=3)

        tk.Label(
            input_card, text="ASSET CLASS:", bg=COLORS["bg_card"], fg=COLORS["text_secondary"], font=FONTS["kpi_label"]
        ).grid(row=2, column=2, sticky=tk.W, padx=6, pady=5)
        self.ent_type = tk.Entry(
            input_card,
            font=FONTS["body"],
            bg=COLORS["bg_input"],
            fg=COLORS["text_primary"],
            insertbackground=COLORS["text_primary"],
            relief=tk.FLAT,
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        self.ent_type.grid(row=2, column=3, sticky=tk.EW, padx=6, pady=5, ipady=3)

        input_card.columnconfigure(1, weight=1)
        input_card.columnconfigure(3, weight=1)

        btn_frame = tk.Frame(input_card, bg=COLORS["bg_card"])
        btn_frame.grid(row=3, column=0, columnspan=4, sticky=tk.W, pady=(10, 2))

        self.add_btn = tk.Button(
            btn_frame,
            text="Add Endpoint",
            command=self.handle_add,
            bg=COLORS["normal"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
        )
        self.add_btn.pack(side=tk.LEFT, padx=(6, 6))

        self.edit_btn = tk.Button(
            btn_frame,
            text="Update Selected",
            command=self.handle_update,
            bg=COLORS["accent_blue"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
        )
        self.edit_btn.pack(side=tk.LEFT, padx=6)

        self.clear_btn = tk.Button(
            btn_frame,
            text="Clear Form",
            command=self.clear_form,
            bg=COLORS["border"],
            fg=COLORS["text_primary"],
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
        )
        self.clear_btn.pack(side=tk.LEFT, padx=6)

        self.rem_btn = tk.Button(
            btn_frame,
            text="Remove Selected",
            command=self.handle_remove,
            bg=COLORS["critical"],
            fg="#ffffff",
            font=FONTS["body_bold"],
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
        )
        self.rem_btn.pack(side=tk.LEFT, padx=6)

        self.refresh_list()

    def refresh_list(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        self.device_config = devices.load_devices()
        bw_data = load_bandwidth_data()
        self.summary_var.set(f"REGISTERED: {len(self.device_config)} | ACTIVE: {len(bw_data)}")

        for mac, info in self.device_config.items():
            bw = bw_data.get(mac, {})
            pkts = bw.get("packets", 0)
            up_mb = bw.get("upload_mb", 0.0)
            down_mb = bw.get("download_mb", 0.0)
            total_mb = bw.get("total_mb", 0.0)
            last_seen = bw.get("last_seen", "Idle")

            self.tree.insert(
                "",
                tk.END,
                values=(
                    mac,
                    info.get("name", "Unknown"),
                    info.get("ip", "N/A"),
                    info.get("type", "Unknown"),
                    f"{pkts:,}",
                    f"{up_mb:.3f}",
                    f"{down_mb:.3f}",
                    f"{total_mb:.3f}",
                    last_seen,
                ),
            )

    def handle_selection(self, _event):
        selected = self.tree.selection()
        if not selected:
            return
        values = self.tree.item(selected[0], "values")
        mac, name, ip, dev_type = values[0], values[1], values[2], values[3]

        self.ent_mac.config(state="normal")
        self.ent_mac.delete(0, tk.END)
        self.ent_mac.insert(0, mac)
        self.ent_mac.config(state="disabled")

        self.ent_name.delete(0, tk.END)
        self.ent_name.insert(0, name)

        self.ent_ip.delete(0, tk.END)
        self.ent_ip.insert(0, ip)

        self.ent_type.delete(0, tk.END)
        self.ent_type.insert(0, dev_type)

    def clear_form(self):
        self.ent_mac.config(state="normal")
        self.ent_mac.delete(0, tk.END)
        self.ent_name.delete(0, tk.END)
        self.ent_ip.delete(0, tk.END)
        self.ent_type.delete(0, tk.END)
        if self.tree.selection():
            self.tree.selection_remove(self.tree.selection())

    def handle_add(self):
        mac = self.ent_mac.get().strip()
        name = self.ent_name.get().strip()
        ip = self.ent_ip.get().strip()
        dev_type = self.ent_type.get().strip()

        if self.ent_mac["state"] == "disabled":
            messagebox.showwarning(
                "Add Error",
                "Form is in Edit mode. Click 'Clear Form' before adding a new device.",
            )
            return

        if not (mac and name and ip and dev_type):
            messagebox.showwarning("Input Error", "All fields are required!")
            return

        devices.add_device(self.device_config, mac, name, ip, dev_type)
        self.refresh_list()
        self.clear_form()
        messagebox.showinfo("Success", f"Device '{name}' added successfully.")

    def handle_update(self):
        if self.ent_mac["state"] != "disabled":
            messagebox.showwarning("Update Error", "Please select a device from the list to update.")
            return

        mac = self.ent_mac.get().strip()
        name = self.ent_name.get().strip()
        ip = self.ent_ip.get().strip()
        dev_type = self.ent_type.get().strip()

        if not (name and ip and dev_type):
            messagebox.showwarning("Input Error", "Name, IP, and Type cannot be empty!")
            return

        devices.update_device(self.device_config, mac, name, ip, dev_type)
        self.refresh_list()
        self.clear_form()
        messagebox.showinfo("Success", f"Device '{name}' updated successfully.")

    def handle_remove(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Selection Error", "Please select a device to remove.")
            return

        for item in selected:
            values = self.tree.item(item, "values")
            mac = values[0]
            devices.remove_device(self.device_config, mac)

        self.refresh_list()
        self.clear_form()
        messagebox.showinfo("Success", "Selected device(s) removed.")
