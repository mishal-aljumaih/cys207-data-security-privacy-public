# Home-NIDS v3.2 — Complete UI & Controls Guide (For Team)

Welcome to **Home-NIDS v3.2**! This guide explains every screen, tab, button, filter, chart, table, and setting in the desktop application so anyone on the team can use and demonstrate it confidently.

---

## 1. How to Launch Home-NIDS v3.2

Run from inside `Home-NIDS-v3.2/` using the project's virtual environment:

```powershell
..\venv\Scripts\python.exe main.py
```

### Available Launch Modes (`main.py`)
| Command | What it does |
| :--- | :--- |
| `python main.py` (or `--ui qt`) | Launches the main **PySide6 (Qt 6) Dark Desktop UI** (`v3.2 Qt`). |
| `python main.py --ui tk` | Opens the legacy Tkinter UI (preserved as a rollback option). |
| `python main.py --cli` | Runs the packet capture engine headlessly in the terminal (add `--quiet` to hide per-packet prints). |
| `python main.py --export` | Generates HTML, JSON, and CSV reports directly into `reports/<YYYY-MM-DD>/<format>/`. |
| `python main.py --test` | Runs all **12 automated verification test suites** (backend + Qt UI). |
| `python main.py --verify-db` | Verifies SQLite database integrity and the SHA-256 audit log chain. |
| `python main.py --migrate-db` | Manually syncs legacy JSON logs into SQLite (`data/home_nids.db`). |

---

## 2. Global Window Layout (Always Visible)

No matter which workspace you are viewing, the main window (`HomeNIDSQtMainWindow`) has three persistent areas:

### A. Top Application Toolbar
From left to right:
1. **Brand & Version Badge (`Home-NIDS` `v3.2 Qt`)** — Identifies the active v3.2 Qt 6 build.
2. **4-Workspace Switcher** — Switches between the 4 main views:
   - **Monitor**: Live dashboard, traffic charts, security score, and real-time threat stream.
   - **Investigate**: Deep forensic alert investigation, attack timeline, 10-point explainability, case management, and DPI logs.
   - **Network & Devices**: Interactive radial topology map, LAN device discovery, trust/quarantine controls, and `config/devices.json` registry editor.
   - **System & Router**: Gateway/Router inspector, Notification Center, Windows OS Toast testing, SHA-256 Audit Log, SQLite diagnostics, Policy settings, and Report exports.
3. **Engine State Badge (`Standby` / `Live Capture` / `Simulation Mode` / `Stopped`)** — Shows whether the NIDS packet engine is currently idle, sniffing live traffic, or running the built-in traffic & attack simulator.
4. **`Notifications (N)` Button** — Shows the count of unread alerts/notifications. Clicking it jumps straight to **System & Router → Notification Center**.
5. **`Start Capture` Button** (Green) — Starts live passive packet capture on your network interface via Scapy (if Npcap/Admin privileges are unavailable, it automatically informs you and falls back to Simulation Mode). Disabled while a capture is already running.
6. **`Simulate` Button** — Runs the built-in safe Traffic & Attack Simulator (generates simulated HTTPS, DNS, HTTP SQL-injection, and SYN port-scan packets tagged `SIMULATED_EVENT` so they do **not** penalize your real Security Score).
7. **`Stop` Button** (Red) — Gracefully stops live capture or simulation and flushes all metrics to SQLite and disk.

### B. Windows System Tray Icon (Taskbar Notification Area)
- Home-NIDS v3.2 keeps a green shield icon in the Windows system tray (`QSystemTrayIcon`).
- **Click / Double-Click** the tray icon to restore and bring the app window to the front.
- **Right-Click** the tray icon for quick actions:
  - **Open Home-NIDS** — Restores the main window.
  - **Test Windows Alert (OS Toast)** — Jumps to Notification Center and fires a native Windows desktop alert banner.
  - **Exit** — Cleanly shuts down all background workers and closes the app.
- Even when the app is **minimized**, native Windows alert banners continue to pop up from this tray icon.

### C. Bottom Status Bar
Displays three live telemetry readouts:
- **`Storage: SQLite WAL (vX | Y.Yms)`** — Current database change version and background polling latency in milliseconds.
- **`Gateway: <Model> (<IP>)`** — Detected router/gateway model and IP address (e.g., `192.168.1.1`).
- **`Throughput: X pkt/s | Pkts: Y | Score: Z/100`** — Live packet rate, total packets captured, and current Network Security Score.

---

## 3. Workspace A: **Monitor**

Designed as your real-time SOC overview screen. It loads immediately on startup (< 1 second).

### 1. Top 4-Pillar Operational Header
| Pillar | What it displays |
| :--- | :--- |
| **SECURITY STATUS** | Current Network Security Score (`0–100`), posture grade (`STRONG`, etc.), and telemetry completeness. |
| **ACTIVE REAL THREATS** | Count of **real** (non-simulated) unresolved threats, plus breakdown of `Crit`, `High`, and `(Sim)` simulated events. |
| **LIVE TRAFFIC** | Current packet rate (`pkt/s`), total packets captured, and total megabytes (`MB`) processed. |
| **NETWORK & GATEWAY** | Online vs total discovered LAN endpoints and detected router/gateway model & IP. |

### 2. Left Primary Column (Charts + Workbench)
- **Real-Time Packet Throughput (30-Second Window)**: Anti-aliased green area/line chart showing live `pkt/s` over the last 30 seconds and the peak `pkt/s`.
- **Protocol & Alert Distribution**: Horizontal bar chart comparing live counts of **TCP**, **UDP**, **DNS**, **HTTP**, **FTP**, and **ALERTS**.
- **Live Threats & Telemetry Workbench**:
  - Header shows live severity summary (`Crit · High · Med · Low · Sim`) and **`Investigate Selected`** button (green) — select any row in the threat table and click it (or double-click a row) to jump directly to that alert in **Investigate**.
  - **Tab 1 — `Live Threat Stream`**: Shows the 20 most recent alerts with columns:
    `Time` | `Origin` (`REAL` or `SIM`) | `Severity` | `Detection Type` | `Source IP` | `Target IP` | `Hits`.
  - **Tab 2 — `Packet & DPI Console`**: Shows batched 500ms live logs (ML alerts, DNS queries, HTTP requests, startup diagnostics). Includes a **`Clear Console`** button.
  - **Bottom Ticker**: Single-line preview of the newest log event.

### 3. Right Column: Security Posture & Factor Breakdown
- Displays the big `100 / 100` score, grade badge, progress bar, telemetry completeness note, and deduction summary.
- **5-Factor Risk Table** (`Security Risk Factor & Evidence` | `Impact`): Explains exactly why points were (or were not) deducted (e.g., active real threats, untrusted devices, open router HTTP admin port 80, etc.).
- **Posture Trend**: Shows the recent history of score changes (e.g., `[100 -> 95 -> 100]`).
- **Cloud Services / DPI Telemetry**: Shows top detected cloud services (Google, Microsoft, Cloudflare, etc.) and DNS/HTTP counts.

---

## 4. Workspace B: **Investigate**

The forensic workbench for analyzing alerts, reviewing raw packet evidence, and managing incident cases.

### 1. Top Forensic Filter & Action Bar
| Control | Purpose |
| :--- | :--- |
| **Severity** dropdown | Filter by `ALL`, `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`. |
| **Status** dropdown | Filter by case status: `ALL`, `OPEN`, `INVESTIGATING`, `RESOLVED`, or `FALSE_POSITIVE`. |
| **Class** dropdown | Filter by classification: `ALL`, `CONFIRMED_THREAT`, `SUSPICIOUS_ACTIVITY`, or `SIMULATED_EVENT`. |
| **Origin** dropdown | Separate `ALL`, `REAL`, or `SIMULATED` alerts. |
| **Query** text box | Free-text search by IP, alert type, protocol, or evidence (press `Enter` or click **Filter**). |
| **`Filter`** button | Applies all active filters and reloads page 1. |
| **`Reset`** button | Resets all dropdowns to `ALL` and clears the search box. |
| **`Clear Alerts`** button (Red) | Prompts for confirmation, then clears all stored alerts from SQLite and `logs/security.json` (and logs the action in the audit trail). |

### 2. Chronological Attack Timeline
- Interactive multi-lane chart plotting up to 120 matching events across 5 lanes:
  - **CRITICAL / HIGH / MEDIUM / LOW**: Real network detections shown as **solid colored circles**.
  - **SIMULATED**: Simulated events shown as **hollow blue diamonds** on their own lane so they never get confused with real attacks.
- **Click any marker** on the timeline to load its full 10-point report in the right inspector drawer.

### 3. Left Master Area (Alerts Table + 3 Forensic Sub-Tabs)
- **Paginated Alerts Table**: Columns `Timestamp`, `Origin`, `Status`, `Severity`, `Alert Type`, `Classification`, `Proto`, `Source IP`, `Target IP`, `Hits`.
  - Pagination controls underneath: **`Prev Page`**, **`Next Page`**, page counter, and **`Rows / Page`** (`50`, `100`, `250`).
- **Bottom Sub-Tabs**:
  1. **`Correlated Incidents (5-Min Window)`**: Groups related alerts within a 5-minute window by actor/target (`Incident ID`, `Origin`, `Max Sev`, `Actor IP`, `Target IP`, `Hits`, `Correlation Basis`). Clicking a row inspects its latest alert.
  2. **`Deep Packet Protocol & GeoIP Stream`**: Shows the latest 50 inspected **DNS**, **HTTP** (with sensitive query params redacted), **FTP** (with `PASS` redacted), and **TLS/JA3** events along with destination country/service GeoIP attribution.
  3. **`Suppressed False-Positive Rules`**: Lists active allowlist rules that ignore noisy traffic. Select a rule and click **`Remove Selected Rule`** to re-enable detection for it.

### 4. Right Detail Drawer (10-Point Playbook & Case Management)
- **`Filter by Source IP`** button: Filters the alerts table to show only alerts from the selected alert's `Source IP`.
- **`Inspect Host`** button: Jumps straight to that `Source IP` in **Workspace C (`Network & Devices`)**.
- **10-Point Explainability Box**: Shows structured forensic details for the selected alert:
  1. What Happened
  2. When It Happened
  3. Source → Target & Geo/Service Attribution
  4. Detector / Engine Rule
  5. Supporting Packet Evidence (ports, bytes, JA3 hash, SNI, analyst notes)
  6. Why This Activity Is Suspicious
  7. Severity & Classification
  8. Confidence Rationale & Limitations
  9. Event Origin Mode (Real vs Simulated)
  10. Recommended Response Playbook
- **Incident Case Status, Analyst Notes & False-Positive Suppression**:
  - **Status** dropdown (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`) + **Analyst Note** input.
  - **`Save Status & Notes`** button: Saves status & notes to SQLite (`RESOLVED` and `FALSE_POSITIVE` alerts no longer penalize your Security Score).
  - **`Suppress Rule (Allowlist)`** button: Marks the alert `FALSE_POSITIVE` and creates a persistent suppression rule for that `(alert_type, src_ip)` pair.

---

## 5. Workspace C: **Network & Devices**

Manages LAN discovery, visual network mapping, device trust, firewall/router quarantine, and `config/devices.json`.

### 1. Top Discovery & Topology Toolbar
| Control | Purpose |
| :--- | :--- |
| **`Scan LAN Now`** button (Green) | Runs a background ARP discovery scan across the local subnet to find online devices and resolve MAC OUI vendors & hostnames. |
| **`Probe Gateway`** button | Probes the default gateway in the background. |
| **Trust** dropdown | Filter devices by `ALL`, `TRUSTED`, `NEW / UNKNOWN`, `UNTRUSTED`, or `BLOCKED`. |
| **State** dropdown | Filter by `ALL DEVICES` or `ONLINE ONLY`. |
| **Search** box | Live search by IP, MAC, hostname, vendor, or device type. |
| **Summary Counter** | Live count of `Online | Trusted | Unknown | Untrusted/Blocked` endpoints. |

### 2. Left Master Area (Topology Map + Device Tables)
- **Interactive Live Network Topology Canvas**:
  - Central **Blue** node = Router / Gateway.
  - Radial endpoint nodes color-coded by status: **Emerald** = Trusted, **Amber** = Unknown, **Red** = Untrusted/Quarantined, **Gray** = Offline.
  - Dashed lines indicate inferred L3/ARP hops.
  - **Click any node** (including the gateway) to inspect it in the right drawer and highlight its row in the table.
- **Bottom Tabs**:
  1. **`Discovered LAN & Asset Registry`**: Unified table merging live ARP discovery, `config/devices.json`, cumulative bandwidth (`Total MB`), and per-device risk scores (`LOW`, `MODERATE`, `HIGH`, `CRITICAL`).
  2. **`Connection, IP-Change & Quarantine History`**: Persistent SQLite log of `CONNECTED`, `NEW_DEVICE`, `IP_CHANGED`, `CONFLICT`, and `QUARANTINE` events.

### 3. Right Detail Drawer (Endpoint Inspector, Quarantine & Asset Registry)
- **Inspector Readout**: Shows device name, IP (and previous IP if changed), MAC (and conflict warning if spoofing detected), OUI vendor, online status, First/Last Seen, Trust & Quarantine status, Device Risk Score rationale, and Upload/Download/Total MB.
- **1. Endpoint Trust Classification**:
  - **`Mark Trusted`** / **`Mark Untrusted`** buttons: Updates device trust status and recalculates risk/Security Score.
- **2. Verified Quarantine**:
  - **`Quarantine Device`** (Red): Prompts for confirmation, then attempts verified Router API block (if supported) or local Windows Firewall isolation rule. If neither can be verified (e.g., read-only ISP ONT and non-admin Windows), it honestly reports `FAILED (Marked UNTRUSTED Only)` instead of faking isolation.
  - **`Release Quarantine`**: Removes quarantine rules and restores the device to `TRUSTED`.
- **3. Asset Registry Profile (`config/devices.json`)**:
  - Fields: **MAC Address**, **IPv4 Address**, **Asset Name**, **Category** (`Workstation / PC`, `Mobile / Tablet`, `IoT / Smart Device`, `Console / Media`, `Router / Gateway`, `Virtual Machine`, `Network Device`).
  - **`Save to Registry`** (Green): Adds or updates the device in `config/devices.json` and marks it Trusted.
  - **`Remove from Registry`**: Deletes the selected MAC entry from `config/devices.json`.

---

## 6. Workspace D: **System & Router**

Central hub for router diagnostics, Windows & In-App notifications, tamper-evident audit logs, SQLite diagnostics, policy settings, and compliance report exports.

### 1. Left Master Area (4 System Sub-Tabs)

#### Tab 1: `Gateway & Router Inspector`
- **`Probe Gateway Now`** button (Green): Triggers an immediate background probe of the default gateway.
- **Telemetry Table**: Shows Default Gateway IP, MAC Address, Manufacturer, Router/Gateway Model, Reachability & Latency, HTTP Admin Port (warns if cleartext port 80 is open), Adapter Family (`none`, `openwrt_luci`, `custom_rest`), and Programmatic Write Support (`DISABLED (READ-ONLY SAFETY MODE)` by default).

#### Tab 2: `Notification Center`
- **Filter** dropdown: `ALL`, `UNREAD ONLY`, `CRITICAL`, `HIGH`, or `MEDIUM`.
- **`Mark Selected Read`** / **`Mark All Read`**: Marks notifications as read in SQLite and updates the top toolbar `Notifications (N)` counter.
- **`Investigate Target`** (Green): Jumps to the target IP/alert in **Investigate**, **Network**, or **Gateway Inspector** depending on notification category (also triggered by double-clicking a row).
- **`Test Windows Alert (OS Toast)`** (Green): Fires a forced native Windows desktop notification banner (`NotificationManager.send_toast(..., force=True)`), bypassing cooldowns and working even when minimized. Updates the **`OS Toast Status:`** line right below the toolbar showing whether delivery **SUCCEEDED** or was **BLOCKED/DISABLED** (with the exact reason), and logs `[TEST NOTIFICATION]` in the Audit Log.
- **`Clear`** (Red): Clears notification history from SQLite.

#### Tab 3: `Security Audit Log`
- **Action Type** filter dropdown: `ALL`, `CAPTURE_CONTROL`, `DEVICE_TRUST`, `QUARANTINE`, `UNQUARANTINE`, `ROUTER_CONFIG`, `ROUTER_AUTH`, `ASSET_REGISTRY`, `NOTIFICATION_ACK`, `SETTINGS_UPDATE`, `REPORT_EXPORT`.
- **`Refresh Audit Trail`** button: Reloads the latest 200 entries.
- **Audit Table**: Shows `ID`, `Timestamp`, `Action Type`, `Target`, `Result`, `SHA-256 Chain` (hover for `Prev` & `Entry` hashes), and `Credential-Redacted Details` (passwords/tokens/API keys are automatically masked as `[REDACTED]`).

#### Tab 4: `SQLite WAL & Compliance Export`
- **`Verify SQLite & Audit Chain`** (Green): Runs `PRAGMA integrity_check` and verifies every cryptographic SHA-256 link in `audit_logs`, printing all table row counts in the diagnostics box below.
- **`Sync JSON -> SQLite`**: Runs an idempotent sync from legacy JSON files into `data/home_nids.db`.
- **Period** dropdown (`all`, `daily` [last 24h], `weekly` [last 7d]) + 4 Export Buttons:
  - **`Export PDF`** (Green) → saves to `reports/<YYYY-MM-DD>/pdf/home_nids_v32_report_<period>_<timestamp>.pdf`
  - **`Export HTML`** → saves to `reports/<YYYY-MM-DD>/html/home_nids_v32_report_<period>_<timestamp>.html`
  - **`Export JSON`** → saves to `reports/<YYYY-MM-DD>/json/home_nids_v32_report_<period>_<timestamp>.json`
  - **`Export CSV`** → saves to `reports/<YYYY-MM-DD>/csv/home_nids_v32_report_<period>_<timestamp>.csv`
  - All 4 date/format folders are created automatically for each new date, and the status feedback prints the saved path.

### 2. Right Detail Drawer (Gateway Integration & Policy Settings)

#### Section 1: `1. Gateway Integration & Safe Session Check`
- Fields: **Adapter Family** (`none`, `openwrt_luci`, `custom_rest`), **Gateway URL**, **Username**, and **Password** (masked; never logged in plaintext).
- **`Save Integration`**: Saves adapter settings to `config/router_config.json`.
- **`Verify Session (Lockout Guard)`** (Green): Safely checks router session authentication while enforcing a lockout guard so your router is never locked out by repeated bad attempts.

#### Section 2: `2. Notification & Detection Policy (app_config.json)`
- **Checkboxes**:
  - `Enable Native Windows 10/11 Desktop Toasts` (`toast_notifications_enabled`)
  - `Allow Notifications for Simulated Test Events` (`notify_on_simulated`)
  - `Enable External GeoIP Lookups (ip-api.com)` (`external_geoip_enabled`)
  - `Enable External Threat Intel (AbuseIPDB v2)` (`external_threat_intel_enabled` — **disabled by default** for offline privacy)
- **Inputs**:
  - **AbuseIPDB API Key** (masked password box; stored locally in `config/app_config.json` only if you enable AbuseIPDB)
  - **Min Toast Severity** (`CRITICAL`, `HIGH`, `MEDIUM`)
  - **Dedup Cooldown** (`5–600 sec`)
  - **Port Scan Ports (10s)** (`5–100` unique ports)
  - **Traffic Surge (10s)** (`5–500 MB`)
- **Action Buttons**:
  - **`Save Policy Configuration`** (Green): Writes changes to `config/app_config.json` (preserving `access_violation_ports`), hot-reloads the detection engine immediately, and logs `SETTINGS_UPDATE` to the audit trail.
  - **`Test Windows Alert (OS Toast)`**: Quick-access button to test native Windows desktop toast delivery right from the Policy panel.

---

## 7. Quick Reference: Important Files in `Home-NIDS-v3.2/`

| Path | Purpose |
| :--- | :--- |
| `config/app_config.json` | Policy thresholds, toast settings, GeoIP toggle, AbuseIPDB opt-in & `access_violation_ports`. |
| `config/devices.json` | Registered LAN devices (`MAC` → `name`, `ip`, `type`, `enabled`). |
| `config/threat_intel_feeds.json` | Local IOC feeds: malicious IPs, CIDRs, domains, and TLS **JA3** fingerprints. |
| `data/home_nids.db` | Primary SQLite WAL database (alerts, DNS, protocol events, device history, notifications, audit chain). |
| `reports/<YYYY-MM-DD>/<format>/` | Auto-organized exported reports (`csv/`, `html/`, `json/`, `pdf/`). |
| `reports/screenshots/` | Captured UI verification screenshots. |
