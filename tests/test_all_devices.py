import sys
import os
import json

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scapy.all import IP, TCP
from src.core.detection import detect_threats, state_port_scan
from src.models.devices import load_devices
from src.models.storage import clear_security_alerts, flush_pending_bandwidth, load_alerts


def test_all_devices():
    print("=" * 60)
    print("STRESS TEST: Verifying Detection for ALL Registered Devices")
    print("=" * 60)

    devices = load_devices()
    if not devices:
        print("[ERROR] No devices found in config/devices.json. Please add some first.")
        sys.exit(1)

    print(f"Found {len(devices)} registered devices.")
    clear_security_alerts()
    state_port_scan.clear()

    success_count = 0
    failure_count = 0

    for idx, (mac, info) in enumerate(devices.items()):
        device_name = info.get("name", "Unknown")
        device_ip = info.get("ip")

        if not device_ip:
            print(f"[-] Skipping {device_name}: No IP address configured.")
            continue

        print(f"Testing Device: {device_name} ({device_ip})...", end=" ")

        # Use distinct attacker IP per device so duplicate-IP entries (e.g. dual 127.0.0.1 MACs)
        # each trigger a fresh PORT_SCAN sliding window.
        attacker_ip = f"10.0.0.{50 + idx}"

        # Simulate 15 SYN packets to unique ports
        for port in range(100, 115):
            packet = IP(src=attacker_ip, dst=device_ip) / TCP(sport=12345, dport=port, flags="S")
            detect_threats(packet, devices)

        flush_pending_bandwidth()

        # Verify both SQLite primary store and legacy logs/security.json mirror
        try:
            db_logs = load_alerts()
            with open("logs/security.json", "r", encoding="utf-8") as f:
                mirror_logs = json.load(f)
            in_db = any(log.get("dst_device") == device_name and log.get("src_ip") == attacker_ip for log in db_logs)
            in_mirror = any(log.get("dst_device") == device_name and log.get("src_ip") == attacker_ip for log in mirror_logs)
            if in_db and in_mirror:
                print("[SUCCESS]")
                success_count += 1
            else:
                print(f"[FAILED] (in_db={in_db}, in_mirror={in_mirror})")
                failure_count += 1
        except Exception as e:
            print(f"[ERROR] {e}")
            failure_count += 1

    print("\n" + "=" * 60)
    print(f"FINAL RESULT: {success_count} Passed, {failure_count} Failed")
    print("=" * 60)
    assert failure_count == 0 and success_count == len(devices), (
        f"Expected {len(devices)}/{len(devices)} devices to pass, got {success_count} passed, {failure_count} failed"
    )


if __name__ == "__main__":
    test_all_devices()
