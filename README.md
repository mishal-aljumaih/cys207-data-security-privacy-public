<div align="center">

# 🛡️ Home-NIDS v3.2

**A Python network intrusion detection system for home networks**
Rule-based detection · Behavioral analytics · Passive DPI · LAN discovery · Qt 6 dashboard

![Python](https://img.shields.io/badge/Python-3.10%2B%20(3.14%20tested)-3776AB?logo=python&logoColor=white)
![UI](https://img.shields.io/badge/UI-PySide6%20(Qt%206)-41CD52?logo=qt&logoColor=white)
![Capture](https://img.shields.io/badge/Capture-Scapy%202.7-orange)
![Storage](https://img.shields.io/badge/Storage-SQLite%20WAL-003B57?logo=sqlite&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-blue)

![Home-NIDS Monitor Dashboard](docs/screenshots/qt_stage_c_monitor.png)

</div>

---

## 📑 Table of Contents

- [Overview](#-overview)
- [Features](#-features)
- [Screenshots](#-screenshots)
- [Architecture](#-architecture)
- [Quick Start](#-quick-start)
- [Usage](#-usage)
- [Configuration](#-configuration)
- [Project Structure](#-project-structure)
- [Testing](#-testing)
- [Privacy & Responsible Use](#-privacy--responsible-use)
- [Known Limitations](#-known-limitations)
- [Roadmap](#-roadmap)
- [License](#-license)

---

## 🔎 Overview

Home-NIDS watches your home network traffic passively and tells you when something looks wrong: a device scanning ports, a spoofed gateway, a DNS-tunneling host, or a known-bad IP. Every alert comes with a plain-language explanation, and the whole network is summarized in a single explainable **0–100 Security Score**.

It combines four layers of detection, so a miss in one can be caught by another:

| Layer | What it does |
|---|---|
| **Rules** | Deterministic checks for known attack patterns |
| **Statistics** | Online baselines that flag deviations from normal behavior |
| **DPI** | Passive protocol inspection with credential redaction |
| **Threat Intel** | Offline indicator matching (IP, CIDR, domain, JA3) |

---

## ✨ Features

### Detection

| Category | Module | Detects |
|---|---|---|
| **Rule-based** | `src/core/detection.py` | TCP SYN & UDP port scans, UDP floods, volumetric surges, SSH/Telnet/SMB/RDP access violations, ARP spoofing & gateway impersonation |
| **Statistical** | `src/core/ml_detector.py`<br>`src/core/traffic_anomaly.py` | Packet-size Z-score (LRO/TSO-aware), connection-rate spikes, outbound exfiltration bursts, DNS/DGA tunneling via Shannon entropy. Uses online Welford/EWMA baselines |
| **DPI** | `src/core/protocol_analyzer.py`<br>`src/core/tls_fingerprint.py` | HTTP / FTP / DNS inspection with automatic `[REDACTED]` credentials; passive TLS ClientHello **JA3** fingerprinting |
| **Threat Intel** | `src/core/threat_intel.py` | Offline IP / CIDR / domain / JA3 matching from `config/threat_intel_feeds.json`; optional opt-in AbuseIPDB lookup |

### Analysis & Visibility

- 📊 **Security Score (0–100)**: deterministic, with a 5-factor breakdown and telemetry-completeness tracking (`src/core/security_score.py`).
- 🧠 **Alert explanations**: 10-point explanation per alert, plus 5-minute incident correlation (`src/core/alert_explainer.py`).
- 🗺️ **Network discovery**: ARP + OUI vendor lookup and an interactive radial topology map (`src/core/network_discovery.py`).
- 🔍 **Router inspector**: read-only gateway inspection (`src/core/router_manager.py`).

### Storage & Reporting

- 💾 Thread-safe **SQLite (WAL)** history with **SHA-256 audit-log chaining** (`src/models/database.py`).
- 📤 One-click export to **HTML, PDF, JSON, CSV** (`src/models/report_exporter.py`).

---

## 🖼️ Screenshots

| Monitor | Investigate |
|---|---|
| ![Monitor Workspace](docs/screenshots/qt_stage_c_monitor.png) | ![Investigate Workspace](docs/screenshots/qt_stage_c_investigate.png) |

| Network & Devices | System & Router |
|---|---|
| ![Network Workspace](docs/screenshots/qt_stage_c_network.png) | ![System Workspace](docs/screenshots/qt_stage_c_system.png) |

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A[Network Interface] -->|Npcap + Scapy| B[Capture Engine]
    B --> C[Rule Detection]
    B --> D[Statistical / Behavioral]
    B --> E[DPI + JA3]
    C --> F[Threat Intel Match]
    D --> F
    E --> F
    F --> G[Alert Explainer<br/>+ Incident Correlation]
    G --> H[(SQLite WAL<br/>+ Audit Chain)]
    G --> I[Security Score]
    H --> J[PySide6 Dashboard]
    I --> J
    H --> K[Report Exporter<br/>HTML · PDF · JSON · CSV]
```

---

## 🚀 Quick Start

### Requirements

- **Python 3.10+** (verified and tested on **Python 3.14.4**)
- **Windows:** install [Npcap](https://npcap.com/) (WinPcap API-compatible mode) before running. See [`requirements.md`](requirements.md).
- **Administrator privileges** are required for live packet capture (Simulation Mode works without Admin).

### Install

```bash
git clone https://github.com/mishal-aljumaih/cys207-data-security-privacy-public.git
cd cys207-data-security-privacy-public

python -m venv venv
venv\Scripts\activate

pip install scapy==2.7.0 PySide6-Essentials==6.12.0 winotify==1.1.0
```

### Run

```bash
python main.py
```

Or double-click **`run_home_nids_qt.bat`** (right-click → *Run as administrator*).

> The legacy Tkinter UI is still available via `python main.py --ui tk` or `run_home_nids_tk.bat` as a rollback option.

---

## 🧭 Usage

`main.py` is a unified entry point for the GUI, CLI, reporting, database maintenance, and test modes:

```bash
# Desktop UI
python main.py                 # Launch PySide6 (Qt 6) UI (default)
python main.py --ui qt         # Explicitly launch PySide6 (Qt 6) UI
python main.py --ui tk         # Launch legacy Tkinter UI

# Headless CLI Packet Capture
python main.py --cli           # Run headless packet capture in terminal
python main.py --cli --quiet   # Run headless capture without per-packet console logs

# Reporting & Verification
python main.py --export        # Export HTML, JSON, and CSV assessment reports
python main.py --test          # Run all 12 verification test suites

# Database Utilities
python main.py --migrate-db    # Migrate historical JSON files into SQLite
python main.py --verify-db     # Verify SQLite schema, integrity, and record counts
python main.py --rollback-db   # Rollback SQLite to pre-migration JSON backup
```

**First-run checklist**

1. Launch the app as administrator (or use Simulation Mode to test safely without live traffic).
2. Select your active network interface.
3. Click **Scan LAN Now** to build your device list.
4. Start capture and watch the Security Score and alerts.

📖 Full UI walkthrough: [`UI_USER_GUIDE_v3.2.md`](UI_USER_GUIDE_v3.2.md)

---

## ⚙️ Configuration

| File | Purpose |
|---|---|
| `config/app_config.json` | Detection thresholds, toast notifications, API toggles (GeoIP, AbuseIPDB) |
| `config/devices.json` | Known LAN devices (MAC, name, IP, type). Ships with **sample lab entries**, so replace them with your own |
| `config/devices.example.json` | Template for the device registry |
| `config/threat_intel_feeds.json` | Local IP / CIDR / domain / JA3 indicators |

Runtime output is created automatically on first run:

| Path | Content |
|---|---|
| `data/home_nids.db` | SQLite history |
| `logs/` | Application logs |
| `reports/` | Exported reports |

---

## 📁 Project Structure

```text
cys207-data-security-privacy-public/
├── main.py                      # Unified CLI / GUI / Test entry point
├── requirements.md              # Packages & Windows Npcap setup
├── UI_USER_GUIDE_v3.2.md        # Qt 6 UI walkthrough
├── run_home_nids_qt.bat         # Launcher: PySide6 (Qt 6) UI
├── run_home_nids_tk.bat         # Launcher: legacy Tkinter UI
├── LICENSE                      # MIT License
├── docs/
│   └── screenshots/             # Sanitized Qt 6 UI screenshots
├── config/
│   ├── app_config.json
│   ├── devices.json
│   ├── devices.example.json
│   └── threat_intel_feeds.json
├── src/
│   ├── core/                    # Capture, detectors, DPI, GeoIP, discovery
│   ├── models/                  # SQLite DB, JSON storage, registry, exporter
│   ├── ui_qt/                   # PySide6 (Qt 6) UI & workspaces
│   └── ui/                      # Legacy Tkinter UI
└── tests/                       # 12 Backend & Qt 6 verification suites
```

---

## 🧪 Testing

Run all 12 verification suites (backend detection, ML false-positive benchmark, SQLite integrity, and PySide6 UI stages):

```bash
python main.py --test
```

---

## 🔐 Privacy & Responsible Use

- **Use only on networks you own or are explicitly authorized to monitor.** Capturing traffic on other people's networks may be illegal.
- Credentials found in HTTP/FTP/DNS traffic are **automatically redacted** (`[REDACTED]`) before storage.
- Detection and scoring run **locally and offline** by default.
- External lookups (**GeoIP**, **AbuseIPDB**) are optional and can be toggled in `config/app_config.json`. When enabled, the queried IPs are sent to the third-party service.

---

## ⚠️ Known Limitations

- Passive monitoring only. Encrypted payloads (TLS) are not decrypted; only metadata such as JA3 is analyzed.
- Visibility depends on where the host sits. On a switched network you see only your own traffic plus broadcast unless you use a mirror port or run on the gateway.
- Statistical detectors need a warm-up period to build baselines and may produce false positives early on.
- Windows is the primary supported platform.

---

## 🗺️ Roadmap

- [ ] Linux / macOS support
- [ ] Docker-based headless mode
- [ ] Automatic threat-feed updates
- [ ] Alert rules editor in the UI
- [ ] CI with automated tests

---

## 📄 License

This project is licensed under the **MIT License** — see the [`LICENSE`](LICENSE) file for details.
