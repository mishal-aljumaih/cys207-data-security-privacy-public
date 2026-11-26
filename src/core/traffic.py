from datetime import datetime


# ============================================================
# TRAFFIC MODULE
# Responsible for Upload / Download / Local traffic
# and bandwidth calculations
# ============================================================


def bytes_to_mb(value):
    return value / (1024 * 1024)


def bytes_to_gb(value):
    return value / (1024 * 1024 * 1024)


def current_time():
    return datetime.now().isoformat(timespec="seconds")


# update counters when traffic stays inside the local LAN
def record_local_traffic(device, packet_length):
    device["packets"] += 1
    device["local_bytes"] += packet_length
    device["total_bytes"] += packet_length
    device["last_seen"] = current_time()


# update counters for outbound traffic leaving the local network
def record_upload(device, packet_length):
    device["packets"] += 1
    device["upload_bytes"] += packet_length
    device["total_bytes"] += packet_length
    device["last_seen"] = current_time()


# update counters for inbound traffic coming from outside
def record_download(device, packet_length):
    device["packets"] += 1
    device["download_bytes"] += packet_length
    device["total_bytes"] += packet_length
    device["last_seen"] = current_time()


def print_traffic(device, direction, packet_length):
    print(
        f"[TRAFFIC] "
        f"{device['name']} | "
        f"{direction:<8} | "
        f"{packet_length:>5} bytes | "
        f"Total: "
        f"{bytes_to_mb(device['total_bytes']):.2f} MB"
    )
