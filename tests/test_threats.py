import os
import sys
from scapy.all import IP, TCP, send

# =====================================================================
# Home-NIDS Port Scan Simulator
# This script simulates a TCP SYN port scan to verify detection logic.
# =====================================================================

# --- CONFIGURATION ---
# Change this to a known device IP in your config/devices.json
TARGET_IP = "127.0.0.1"
SOURCE_IP = "127.0.0.1"
START_PORT = 20
NUM_PORTS = 15 # Must be > PORT_SCAN_THRESHOLD (10)
# ---------------------

def simulate_scan():
    print("=" * 50)
    print(f"Simulating Port Scan: {SOURCE_IP} -> {TARGET_IP}")
    print(f"Sending {NUM_PORTS} SYN packets to unique ports...")
    print("=" * 50)

    try:
        for i in range(NUM_PORTS):
            port = START_PORT + i
            # Construct TCP SYN packet
            # flags="S" indicates SYN
            pkt = IP(src=SOURCE_IP, dst=TARGET_IP) / TCP(sport=12345, dport=port, flags="S")

            send(pkt, verbose=False)
            print(f"[+] Sent SYN to port {port}")

        print("\n[SUCCESS] Simulation complete.")
        print("Check 'logs/security.log' to verify detection.")

    except PermissionError:
        print("\n[ERROR] Permission denied. Please run this script as Administrator.")
    except Exception as e:
        print(f"\n[ERROR] Simulation failed: {e}")

if __name__ == "__main__":
    # Warning: Only use this on networks/devices you own.
    simulate_scan()
