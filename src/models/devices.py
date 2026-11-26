import json
import os
import tempfile
import threading
import time
from datetime import datetime


# ============================================================
# DEVICES MODULE
# Responsible for device identification, hot-reload, and IP tracking
# ============================================================

_devices_lock = threading.Lock()
_cached_config = None
_cached_mtime = 0.0
_cached_path = None


def _get_config_path(filename="devices.json"):
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    root_dir = os.path.dirname(base_dir)
    if not os.path.isabs(filename):
        filename = os.path.join(root_dir, "config", os.path.basename(filename))
    return filename


def load_devices(filename="devices.json"):
    global _cached_config, _cached_mtime, _cached_path
    filepath = _get_config_path(filename)

    with _devices_lock:
        try:
            mtime = os.path.getmtime(filepath)
        except OSError:
            mtime = 0.0

        with open(filepath, "r", encoding="utf-8") as file:
            data = json.load(file)

        _cached_config = data
        _cached_mtime = mtime
        _cached_path = filepath
        return data


def reload_devices_if_changed(current_config=None, filename="devices.json"):
    """
    Hot-reloads devices.json only when its file modification timestamp changes.
    """
    global _cached_config, _cached_mtime, _cached_path
    filepath = _get_config_path(filename)
    try:
        mtime = os.path.getmtime(filepath)
    except OSError:
        return current_config if current_config is not None else {}

    if _cached_config is None or filepath != _cached_path or mtime > _cached_mtime:
        try:
            return load_devices(filename)
        except Exception:
            return current_config if current_config is not None else (_cached_config or {})

    return current_config if current_config is not None else _cached_config


def save_devices(device_config, filename="devices.json"):
    """
    Atomically saves the device configuration dictionary back to the JSON file.
    """
    global _cached_config, _cached_mtime, _cached_path
    filepath = _get_config_path(filename)
    parent = os.path.dirname(filepath)
    os.makedirs(parent, exist_ok=True)

    with _devices_lock:
        tmp_path = None
        try:
            # write to a temp file first and swap it atomically so devices.json never gets corrupted
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=parent,
                prefix=".tmp_dev_",
                suffix=".json",
                delete=False,
            ) as tmp:
                tmp_path = tmp.name
                json.dump(device_config, tmp, indent=4, ensure_ascii=False)
                tmp.flush()
                os.fsync(tmp.fileno())
            for attempt in range(6):
                try:
                    os.replace(tmp_path, filepath)
                    break
                except PermissionError:
                    if attempt == 5:
                        raise
                    time.sleep(0.015)
        except Exception:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise

        try:
            _cached_mtime = os.path.getmtime(filepath)
            _cached_config = device_config
            _cached_path = filepath
        except OSError:
            pass


def add_device(
    device_config,
    mac,
    name,
    ip,
    device_type,
    filename="devices.json"
):
    """
    Adds a new device to the configuration and saves it to disk.
    """
    mac = mac.lower()
    device_config[mac] = {
        "name": name,
        "type": device_type,
        "ip": ip,
        "enabled": True
    }
    save_devices(device_config, filename)
    return device_config


def remove_device(
    device_config,
    mac,
    filename="devices.json"
):
    """
    Removes a device from the configuration by MAC address and saves to disk.
    """
    mac = mac.lower()
    if mac in device_config:
        del device_config[mac]
        save_devices(device_config, filename)
    return device_config


def update_device(
    device_config,
    mac,
    name,
    ip,
    device_type,
    filename="devices.json"
):
    """
    Updates an existing device in the configuration and saves it to disk.
    """
    mac = mac.lower()
    if mac in device_config:
        device_config[mac] = {
            "name": name,
            "type": device_type,
            "ip": ip,
            "enabled": device_config[mac].get("enabled", True)
        }
        save_devices(device_config, filename)
        return True, device_config
    return False, device_config


# ============================================================
# FIND DEVICE
#
# MAC address is the primary identity.
# IP address is only used as a fallback.
# Respects the 'enabled' flag on each device entry.
# ============================================================


def find_device(
    device_config,
    mac=None,
    ip=None
):
    if not isinstance(device_config, dict):
        return None, None

    # --------------------------------------------------------
    # MAC ADDRESS (ignore dummy loopback MAC unless no IP match)
    # --------------------------------------------------------

    if mac and mac != "00:00:00:00:00:00":
        mac_lower = mac.lower()
        if mac_lower in device_config:
            info = device_config[mac_lower]
            if info.get("enabled", True):
                return mac_lower, info
            return None, None

    # --------------------------------------------------------
    # IP ADDRESS FALLBACK
    # --------------------------------------------------------

    if ip:
        for config_mac, info in device_config.items():
            if info.get("ip") == ip and info.get("enabled", True):
                return config_mac, info

    if mac and mac.lower() in device_config:
        info = device_config[mac.lower()]
        if info.get("enabled", True):
            return mac.lower(), info

    return None, None


# ============================================================
# INITIALIZE DEVICE
# ============================================================


def initialize_device(
    devices,
    config_mac,
    packet_mac,
    ip,
    info
):
    now = datetime.now().isoformat(timespec="seconds")
    devices[config_mac] = {
        "mac": packet_mac,
        "configured_mac": config_mac,
        "ip": ip,
        "name": info["name"],
        "type": info["type"],
        "packets": 0,
        "upload_bytes": 0,
        "download_bytes": 0,
        "local_bytes": 0,
        "total_bytes": 0,
        "first_seen": now,
        "last_seen": now
    }


# ============================================================
# CHECK LOCAL DEVICE
# ============================================================


def is_local_device(
    device_config,
    mac
):
    if not mac or not isinstance(device_config, dict):
        return False

    info = device_config.get(mac.lower())
    return bool(info and info.get("enabled", True))
