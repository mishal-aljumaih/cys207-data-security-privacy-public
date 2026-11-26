"""
Home-NIDS v3.2 - Passive Encrypted Traffic Analysis (ETA / JA3 Fingerprinting)
==============================================================================
Implements zero-decryption passive TLS ClientHello inspection:
- Extracts TLS record/handshake version, cipher suites, extensions,
  elliptic curves (supported_groups), EC point formats, and SNI hostname.
- Filters out RFC 8701 GREASE values per the standard Salesforce JA3 specification.
- Computes the canonical JA3 string and 32-char lowercase MD5 JA3 fingerprint.
"""

import hashlib
import struct
from typing import Any, Dict, List, Optional


_TLS_VERSION_NAMES = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}


def is_grease_value(val: int) -> bool:
    """Return True if 16-bit integer matches an RFC 8701 GREASE value (0x?a?a)."""
    return (val & 0x0F0F) == 0x0A0A and ((val >> 8) == (val & 0xFF))


def _parse_sni(ext_data: bytes) -> Optional[str]:
    """Extract Server Name Indication (extension 0x0000) if present."""
    if len(ext_data) < 5:
        return None
    list_len = struct.unpack("!H", ext_data[0:2])[0]
    offset = 2
    end = min(len(ext_data), 2 + list_len)
    while offset + 3 <= end:
        name_type = ext_data[offset]
        name_len = struct.unpack("!H", ext_data[offset + 1 : offset + 3])[0]
        offset += 3
        if offset + name_len > end:
            break
        if name_type == 0:
            try:
                return ext_data[offset : offset + name_len].decode("ascii", errors="ignore").strip()
            except Exception:
                return None
        offset += name_len
    return None


def _parse_supported_versions(ext_data: bytes) -> Optional[int]:
    """Extract highest TLS version from supported_versions extension (0x002b)."""
    if len(ext_data) < 3:
        return None
    list_len = ext_data[0]
    versions: List[int] = []
    offset = 1
    end = min(len(ext_data), 1 + list_len)
    while offset + 2 <= end:
        ver = struct.unpack("!H", ext_data[offset : offset + 2])[0]
        if not is_grease_value(ver):
            versions.append(ver)
        offset += 2
    return max(versions) if versions else None


def parse_tls_client_hello(payload: bytes) -> Optional[Dict[str, Any]]:
    """
    Passively parse a TLS ClientHello from a raw TCP payload without decrypting traffic.

    Returns a dictionary containing JA3 fields, `ja3_string`, `ja3_hash`, `tls_version`,
    and optional `sni`, or None if the payload is not a valid TLS ClientHello.
    """
    if not payload or len(payload) < 43:
        return None

    # TLS Record Layer: ContentType=0x16 (Handshake), Major=0x03, Length
    content_type = payload[0]
    record_ver = struct.unpack("!H", payload[1:3])[0]
    record_len = struct.unpack("!H", payload[3:5])[0]
    if content_type != 0x16 or (record_ver >> 8) != 0x03 or record_len < 38:
        return None

    # Handshake Header: HandshakeType=0x01 (ClientHello)
    if len(payload) < 9 or payload[5] != 0x01:
        return None

    hs_len = int.from_bytes(payload[6:9], "big")
    hs_end = min(len(payload), 9 + hs_len)
    pos = 9

    if pos + 34 > hs_end:
        return None

    client_version = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2 + 32  # client_version (2) + random (32)

    # Session ID
    if pos + 1 > hs_end:
        return None
    session_id_len = payload[pos]
    pos += 1 + session_id_len
    if pos + 2 > hs_end:
        return None

    # Cipher Suites
    cipher_suites_len = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2
    if pos + cipher_suites_len > hs_end or cipher_suites_len % 2 != 0:
        return None

    cipher_suites: List[int] = []
    for i in range(0, cipher_suites_len, 2):
        cs = struct.unpack("!H", payload[pos + i : pos + i + 2])[0]
        # skip GREASE values so they don't change the JA3 hash between connections
        if not is_grease_value(cs):
            cipher_suites.append(cs)
    pos += cipher_suites_len

    # Compression Methods
    if pos + 1 > hs_end:
        return None
    comp_len = payload[pos]
    pos += 1 + comp_len

    extensions: List[int] = []
    elliptic_curves: List[int] = []
    ec_point_formats: List[int] = []
    sni: Optional[str] = None
    negotiated_tls_ver: Optional[int] = None

    # Extensions (optional in older SSL/TLS)
    if pos + 2 <= hs_end:
        ext_total_len = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2
        ext_end = min(hs_end, pos + ext_total_len)
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", payload[pos : pos + 4])
            pos += 4
            if pos + ext_len > ext_end:
                break
            ext_data = payload[pos : pos + ext_len]
            pos += ext_len

            if is_grease_value(ext_type):
                continue

            extensions.append(ext_type)

            if ext_type == 0x0000 and sni is None:
                sni = _parse_sni(ext_data)
            elif ext_type == 0x000A and len(ext_data) >= 2:
                curves_len = struct.unpack("!H", ext_data[0:2])[0]
                c_end = min(len(ext_data), 2 + curves_len)
                for idx in range(2, c_end - 1, 2):
                    curve_id = struct.unpack("!H", ext_data[idx : idx + 2])[0]
                    if not is_grease_value(curve_id):
                        elliptic_curves.append(curve_id)
            elif ext_type == 0x000B and len(ext_data) >= 1:
                pf_len = ext_data[0]
                p_end = min(len(ext_data), 1 + pf_len)
                for idx in range(1, p_end):
                    ec_point_formats.append(ext_data[idx])
            elif ext_type == 0x002B:
                negotiated_tls_ver = _parse_supported_versions(ext_data)

    # build the JA3 string in standard order and hash it with MD5
    ja3_string = (
        f"{client_version},"
        f"{'-'.join(str(c) for c in cipher_suites)},"
        f"{'-'.join(str(e) for e in extensions)},"
        f"{'-'.join(str(g) for g in elliptic_curves)},"
        f"{'-'.join(str(p) for p in ec_point_formats)}"
    )
    ja3_hash = hashlib.md5(ja3_string.encode("ascii")).hexdigest()

    effective_ver = negotiated_tls_ver or client_version
    tls_version_name = _TLS_VERSION_NAMES.get(effective_ver, f"0x{effective_ver:04x}")

    return {
        "tls_version": tls_version_name,
        "client_version": client_version,
        "cipher_suites": cipher_suites,
        "extensions": extensions,
        "elliptic_curves": elliptic_curves,
        "ec_point_formats": ec_point_formats,
        "sni": sni,
        "ja3_string": ja3_string,
        "ja3_hash": ja3_hash,
    }
