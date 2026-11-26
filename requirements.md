# Home-NIDS v3.2 — Dependencies & Requirements

This document lists and explains all software, Python packages, and system drivers required to run **Home-NIDS v3.2**.

---

## 1. Python Environment
- **Python 3.10+** (recommended: Python 3.11 or 3.12 on Windows 10/11)

---

## 2. Third-Party Python Packages

| Package | Version | Required? | Purpose in Home-NIDS |
| :--- | :--- | :--- | :--- |
| `scapy` | `2.7.0` | **Yes** | Captures live network packets (`sniff`), parses Ethernet/IP/TCP/UDP/ARP/DNS layers, and builds test packets for Simulation Mode and unit tests. |
| `PySide6-Essentials` | `6.12.0` | **Yes** (for default Qt UI) | Powers the modern dark-theme desktop GUI (`src/ui_qt/`), custom `QPainter` charts, network topology canvas, system tray icon, and native PDF export (`QPdfWriter`). |
| `winotify` | `1.1.0` | **Optional** | Optional fallback library for Windows 10/11 desktop toast notifications when running outside the Qt system tray. |

### Quick Install
```bash
pip install scapy==2.7.0 PySide6-Essentials==6.12.0 winotify==1.1.0
```

> **Note:** If you only want to run the legacy Tkinter UI (`python main.py --ui tk`) or headless CLI mode (`python main.py --cli`), `scapy` is still required, while `PySide6-Essentials` is only needed for the default Qt 6 UI and PDF export.

---

## 3. System Driver Requirement (Windows)
- **Npcap** (https://npcap.com/) — Required by `scapy` on Windows to capture live packets from network adapters.
  - During Npcap installation, enable **"Install Npcap in WinPcap API-compatible Mode"**.
  - Live packet capture typically requires running the terminal/app as **Administrator**.
  - **Simulation Mode** works without Administrator privileges or live network traffic.

---

## 4. Python Standard Library Modules Used
No extra installation is needed for these built-in modules:
- `sqlite3` — Local WAL-mode historical database (`data/home_nids.db`)
- `tkinter` — Legacy fallback desktop UI (`src/ui/`)
- `ipaddress` — Private/LAN/CIDR subnet classification
- `threading` — Background capture, discovery, and non-blocking I/O
- `urllib` — Optional read-only router probing, GeoIP (`ip-api.com`), and AbuseIPDB lookups
- `hashlib`, `struct`, `json`, `csv`, `html`, `argparse`, `os`, `re` — JA3 MD5 hashing, TLS ClientHello parsing, SHA-256 audit chain, config/report export
