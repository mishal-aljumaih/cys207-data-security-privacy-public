import sys
import os
import json
import time
from datetime import datetime

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scapy.all import IP, TCP
from src.core.detection import detect_threats
from src.models.devices import load_devices
from src.models.storage import log_security_event

def clear_logs():
    log_file = "logs/security.json"
    if os.path.exists(log_file):
        with open(log_file, 'w') as f:
            json.dump([], f)

def count_alerts():
    try:
        with open("logs/security.json", "r") as f:
            return len(json.load(f))
    except:
        return 0

def run_test_case(name, packets, expected_alert=False):
    print(f"Testing: {name}...", end=" ")
    
    initial_alerts = count_alerts()
    for pkt in packets:
        detect_threats(pkt, load_devices())
    
    final_alerts = count_alerts()
    success = (final_alerts > initial_alerts) == expected_alert
    
    status = "PASS" if success else "FAIL"
    print(f"[{status}]" + (" (Alert generated)" if expected_alert and success else "" if not expected_alert and success else " (Unexpected behavior)"))
    return success

def main():
    clear_logs()
    devices = load_devices()
    
    # Ensure localhost is registered
    devices["00:00:00:00:00:00"] = {"name": "Localhost-Test", "type": "Test", "ip": "127.0.0.1", "enabled": True}
    
    target1 = "127.0.0.1"
    target2 = "192.168.100.90"  # Target workstation IP for test
    source = "10.0.0.50"
    
    results = {}

    # 1. Normal Traffic (few ports)
    pkts1 = [IP(src=source, dst=target1)/TCP(sport=12345, dport=80, flags="S") for _ in range(5)]
    results["Normal Traffic"] = run_test_case("Normal Traffic", pkts1, False)

    # 2. Below Threshold (9 ports < 10)
    pkts2 = [IP(src=source, dst=target1)/TCP(sport=12345, dport=p, flags="S") for p in range(20, 29)]
    results["Below Threshold"] = run_test_case("Below Threshold", pkts2, False)

    # 3. Threshold Exceeded (15 ports)
    pkts3 = [IP(src=source, dst=target1)/TCP(sport=12345, dport=p, flags="S") for p in range(100, 115)]
    results["Threshold Exceeded"] = run_test_case("Threshold Exceeded", pkts3, True)

    # 4. Duplicate Prevention (Send more to same target)
    pkts4 = [IP(src=source, dst=target1)/TCP(sport=12345, dport=p, flags="S") for p in range(200, 215)]
    # We expect no NEW alert because it should be reset/cleared after first alert or handled by window
    results["Duplicate Prevention"] = run_test_case("Duplicate Prevention", pkts4, False)

    # 5. Different Target
    pkts5 = [IP(src=source, dst=target2)/TCP(sport=12345, dport=p, flags="S") for p in range(300, 315)]
    results["Different Target"] = run_test_case("Different Target", pkts5, True)

    # 6. Verify Final Log Contents
    print("\nVerifying final log structure...", end=" ")
    try:
        with open("logs/security.json", "r") as f:
            logs = json.load(f)
            last_log = logs[-1]
            valid = all(k in last_log for k in ["alert_type", "severity", "src_ip", "dst_ip", "dst_device", "port_count", "ports", "timestamp"])
            results["Log Structure"] = valid
            print("[PASS]" if valid else "[FAIL]")
    except Exception as e:
        results["Log Structure"] = False
        print(f"[FAIL] {e}")

    print("\n" + "="*30)
    print("FINAL REPORT")
    print("="*30)
    for test, res in results.items():
        print(f"{test:25}: {'PASS' if res else 'FAIL'}")

if __name__ == "__main__":
    main()
