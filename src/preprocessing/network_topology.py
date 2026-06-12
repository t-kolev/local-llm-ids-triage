"""
Network Topology Enrichment
Classifies IP addresses against the known internal infrastructure of the
monitored environment and infers flow direction. Used by the FULL view
mode to provide the model with environmental context that is not present
in the raw alert.

Design note: only INTERNAL assets are described here. External addresses
are labelled simply as "external" — the attack-source subnet of the
UNSW-NB15 dataset is deliberately not disclosed, because doing so would
allow the dataset's ground-truth structure to be recovered from the
source address alone.
"""
from __future__ import annotations
from ipaddress import ip_address, ip_network, IPv4Network, IPv4Address

# ─────────────────────────────────────────────
# Known internal infrastructure
# ─────────────────────────────────────────────
INTERNAL_SERVER_NET: IPv4Network = ip_network("149.171.126.0/24")
INTERNAL_CLIENT_NET: IPv4Network = ip_network("59.166.0.0/24")
SENSOR_IPS: set[str] = {"10.0.2.15"}

# Role labels
ROLE_INTERNAL_SERVER = "internal_server"
ROLE_INTERNAL_CLIENT = "internal_client"
ROLE_SENSOR = "sensor"
ROLE_EXTERNAL = "external"
ROLE_UNKNOWN = "unknown"


def classify_ip(ip: str | None) -> str:
    """Classify a single IP against the known internal infrastructure."""
    if not ip:
        return ROLE_UNKNOWN
    if ip in SENSOR_IPS:
        return ROLE_SENSOR
    try:
        addr = ip_address(ip)
    except ValueError:
        return ROLE_UNKNOWN
    if isinstance(addr, IPv4Address):
        if addr in INTERNAL_SERVER_NET:
            return ROLE_INTERNAL_SERVER
        if addr in INTERNAL_CLIENT_NET:
            return ROLE_INTERNAL_CLIENT
    return ROLE_EXTERNAL


def infer_direction(src_role: str, dst_role: str) -> str:
    """Infer a coarse flow direction label from the source and destination roles."""
    internal = {ROLE_INTERNAL_SERVER, ROLE_INTERNAL_CLIENT}

    if src_role in internal and dst_role in internal:
        return "lateral"
    if src_role == ROLE_EXTERNAL and dst_role in internal:
        return "external_inbound"
    if src_role in internal and dst_role == ROLE_EXTERNAL:
        return "internal_outbound"
    if ROLE_SENSOR in (src_role, dst_role):
        return "sensor_traffic"
    return "unknown"


def build_topology_block(src_ip: str | None, dst_ip: str | None) -> dict:
    """
    Build the topology enrichment block for a single alert.
    Returns a dict with src_role, dst_role, and direction.
    """
    src_role = classify_ip(src_ip)
    dst_role = classify_ip(dst_ip)
    return {
        "src_role": src_role,
        "dst_role": dst_role,
        "direction": infer_direction(src_role, dst_role),
    }
