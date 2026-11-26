import sys
import os

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scapy.all import IP, TCP
from src.core.detection import detect_threats
from src.models.devices import load_devices
from datetime import datetime

def test_port_scan_logic():
    print("=" * 50)
    print("Verifying Port Scan Detection Logic (Bypassing NIC)")
    print("=" * 50)

    # 1. Setup environment
    devices = load_devices()
    
    # Ensure 127.0.0.1 is registered in the local devices dict for this test
    devices["00:00:00:00:00:00"] = {"name": "Localhost-Test", "type": "Test", "ip": "127.0.0.1", "enabled": True}
    
    src_ip = "127.0.0.1"
    dst_ip = "127.0.0.1"
    
    print(f"Simulating 15 SYN packets from {src_ip} to {dst_ip}...")

    # 2. Simulate a burst of SYN packets directly into the logic
    for port in range(20, 35):
        # Create a fake Scapy packet (not sent over network, just created in memory)
        packet = IP(src=src_ip, dst=dst_ip) / TCP(sport=12345, dport=port, flags="S")
        
        # Manually call the detection function
        try:
            detect_threats(packet, devices)
            print(f"Processed packet for port {port}...")
        except Exception as e:
            print(f"Error processing port {port}: {e}")

    print("\nDONE! Now check 'logs/security.log' to see if the alert was triggered.")
    print("=" * 50)

if __name__ == "__main__":
    test_port_scan_logic()
