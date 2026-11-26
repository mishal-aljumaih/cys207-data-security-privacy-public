from scapy.all import UDP, DNS, DNSQR


# ============================================================
# DNS MONITORING MODULE
# Responsible for detecting DNS queries and creating DNS records
# ============================================================


def process_dns_packet(
    packet,
    source_mac,
    source_ip,
    destination_ip,
    find_device,
    device_config
):
    # only look at UDP packets that actually carry a DNS query
    if not (UDP in packet and DNS in packet and DNSQR in packet):
        return None

    dns_layer = packet[DNS]

    # qr = 0 means query, qr = 1 means response (we only log outgoing queries)
    if dns_layer.qr != 0:
        return None

    # decode the queried domain name and strip the trailing dot
    try:
        domain = packet[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
    except Exception:
        domain = "unknown"

    # try matching the source MAC/IP to a known device in our config
    dns_config_mac, dns_info = find_device(device_config, source_mac, source_ip)

    device_name = "Unknown Device"
    device_type = "Unknown"
    if dns_info is not None:
        device_name = dns_info["name"]
        device_type = dns_info["type"]

    # build the DNS log record dictionary
    dns_record = {
        "device": device_name,
        "type": device_type,
        "mac": source_mac,
        "ip": source_ip,
        "domain": domain,
        "dns_server": destination_ip,
        "protocol": "UDP",
        "port": 53,
    }
    return dns_record
