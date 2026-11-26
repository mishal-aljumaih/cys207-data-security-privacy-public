# Home-NIDS v3.2

A Python-based **Home Network Intrusion Detection System (NIDS)** combining rule-based threat detection, online statistical/behavioral anomaly analysis, passive Deep Packet Inspection (DPI), LAN device discovery, and a PySide6 (Qt 6) desktop dashboard.

---

## Key Features

- **Hybrid Threat Detection**
  - **Deterministic Rules (`src/core/detection.py`):** TCP SYN & UDP port scans, UDP floods, volumetric traffic surges, management port access violations (SSH/Telnet/SMB/RDP), and Layer-2 ARP spoofing / gateway impersonation.
  - **Statistical & Behavioral Engine (`src/core/ml_detector.py`, `src/core/traffic_anomaly.py`):** Online Welford/EWMA baselines, packet-size Z-score (with TCP LRO/TSO awareness), connection rate spikes, outbound exfiltration bursts, and Shannon-entropy DNS/DGA tunneling checks.
  - **Deep Packet Inspection (`src/core/protocol_analyzer.py`, `src/core/tls_fingerprint.py`):** HTTP/FTP/DNS inspection with automatic credential redaction (`[REDACTED]`), plus passive TLS ClientHello **JA3** fingerprinting.
  - **Threat Intelligence (`src/core/threat_intel.py`):** Offline IP, CIDR, domain, and JA3 indicator matching (`config/threat_intel_feeds.json`), with optional opt-in AbuseIPDB lookup.
- **Explainable Security Score & Incident Correlation**
  - Deterministic `0–100` Security Score (`src/core/security_score.py`) with 5-factor breakdown and telemetry completeness tracking.
  - 10-point alert explanations and 5-minute incident correlation (`src/core/alert_explainer.py`).
- **Network Discovery & Router Inspection**
  - ARP + OUI vendor device discovery (`src/core/network_discovery.py`) and interactive radial topology map.
  - Read-only gateway/router inspector (`src/core/router_manager.py`).
- **Storage & Reporting**
  - Thread-safe **SQLite (WAL mode)** historical storage (`src/models/database.py`) with SHA-256 audit log chaining.
  - One-click export to **HTML, PDF, JSON, and CSV** (`src/models/report_exporter.py`).

---

## Project Structure

```text
Home-NIDS-v3.2/
├── main.py                     # Unified CLI / GUI / Test entry point
├── requirements.md             # Python packages & Windows Npcap setup guide
├── UI_USER_GUIDE_v3.2.md       # Detailed walkthrough of the Qt 6 UI
├── run_home_nids_qt.bat        # Windows launcher for PySide6 (Qt 6) UI
├── run_home_nids_tk.bat        # Windows launcher for legacy Tkinter UI
├── config/
│   ├── app_config.json         # Detection thresholds, toast & API settings
│   ├── devices.json            # Known LAN devices (MAC, name, IP, type)
│   ├── devices.example.json    # Example device registry template
│   └── threat_intel_feeds.json # Local IP/CIDR/Domain/JA3 threat indicators
├── src/
│   ├── core/                   # Capture engine, detectors, DPI, GeoIP, discovery
│   ├── models/                 # SQLite DB, JSON storage, device registry, exporter
│   ├── ui_qt/                  # PySide6 (Qt 6) desktop UI & workspaces
│   └── ui/                     # Legacy Tkinter UI (rollback option)
└── tests/                      # Backend & Qt 6 verification test suites
```

---

## Quick Start

1. **Install dependencies** (see [requirements.md](requirements.md)):
   ```bash
   pip install scapy==2.7.0 PySide6-Essentials==6.12.0 winotify==1.1.0
   ```
2. **Launch the Desktop UI (PySide6 Qt 6 — Default):**
   ```bash
   python main.py
   ```
   *(Or double-click `run_home_nids_qt.bat` on Windows.)*

3. **Other Run Modes:**
   ```bash
   python main.py --ui tk     # Launch legacy Tkinter UI
   python main.py --cli       # Run headless packet capture in terminal
   python main.py --export    # Export HTML, JSON, and CSV reports
   python main.py --test      # Run all verification test suites
   ```

---

## Notes on Privacy & Configuration
- `config/devices.json` ships with sample lab entries; update it (or use **Scan LAN Now** in the UI) for your own network.
- Runtime databases (`data/home_nids.db`), logs (`logs/`), and exported reports (`reports/`) are generated automatically on first run.
- External GeoIP and AbuseIPDB lookups can be toggled in `config/app_config.json`.
